package routes

import (
	errors "errors"
	url "net/url"
	strings "strings"
	time "time"
	utf8 "unicode/utf8"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	models "ipb/server/models"
)

// The limits Pushover documents, kept so a script written for it fits.
const (
	sendTitleMax    = 250
	sendMessageMax  = 1024
	sendURLMax      = 512
	sendURLTitleMax = 100

	repeatEveryDefault = 60 * time.Second
	repeatEveryMin     = 30 * time.Second
	repeatForDefault   = time.Hour
	repeatForMax       = 3 * time.Hour
)

// sendRequest takes Pushover's field names, as JSON or a form. Fields it does
// not know are ignored, so a script written for Pushover works as it stands.
type sendRequest struct {
	Token    string `json:"token" form:"token"`
	User     string `json:"user" form:"user"`
	Title    string `json:"title" form:"title"`
	Message  string `json:"message" form:"message"`
	URL      string `json:"url" form:"url"`
	URLTitle string `json:"url_title" form:"url_title"`
	Priority int    `json:"priority" form:"priority"`
	TTL      int    `json:"ttl" form:"ttl"`
	Retry    int    `json:"retry" form:"retry"`
	Expire   int    `json:"expire" form:"expire"`
}

// sendReply is the shape Pushover's clients read.
type sendReply struct {
	Status  int    `json:"status" jsonschema_description:"Always 1. A refusal has 0, and errors says why."`
	Request string `json:"request" jsonschema_description:"An id for this send."`
}

func ( sendReply ) APIName() ( name string ) { name = "MessageSent"; return }

// sendRefused is this app's usual refusal with the fields Pushover's clients
// read added.
func sendRefused( message string ) ( err error ) {
	err = refuse( fiber.StatusBadRequest , message , fiber.Map{ "status": 0 , "errors": []string{ message } } )
	return
}

func bearerToken( c fiber.Ctx ) ( token string ) {
	header := c.Get( fiber.HeaderAuthorization )
	if len( header ) > 7 && strings.EqualFold( header[ :7 ] , "Bearer " ) {
		token = strings.TrimSpace( header[ 7: ] )
	}
	return
}

func validLink( raw string ) ( ok bool ) {
	parsed , err := url.Parse( raw )
	ok = err == nil && ( parsed.Scheme == "http" || parsed.Scheme == "https" ) && parsed.Host != ""
	return
}

// outgoing checks a request's content; refusal is what to tell the caller.
func ( body *sendRequest ) outgoing() ( message models.OutgoingMessage , refusal string ) {
	text := strings.TrimSpace( body.Message )
	title := strings.TrimSpace( body.Title )
	switch {
	case text == "":
		refusal = "message cannot be blank"
	case utf8.RuneCountInString( text ) > sendMessageMax:
		refusal = "message is too long"
	case utf8.RuneCountInString( title ) > sendTitleMax:
		refusal = "title is too long"
	case utf8.RuneCountInString( body.URL ) > sendURLMax || ( body.URL != "" && validLink( body.URL ) == false ):
		refusal = "url must be a full http or https address"
	case utf8.RuneCountInString( body.URLTitle ) > sendURLTitleMax:
		refusal = "url_title is too long"
	case body.Priority < models.PriorityInboxOnly || body.Priority > models.PriorityRepeat:
		refusal = "priority must be from -2 to 2"
	case body.TTL < 0 || time.Duration( body.TTL ) * time.Second > models.MaxPushTTL:
		refusal = "ttl must be up to 28 days in seconds"
	}
	if refusal != "" { return }

	message = models.OutgoingMessage{
		Title:       title,
		Body:        text,
		URL:         body.URL,
		URLTitle:    body.URLTitle,
		Priority:    body.Priority,
		TTL:         models.DefaultPushTTL,
		RepeatEvery: repeatEveryDefault,
		RepeatFor:   repeatForDefault,
	}
	if body.TTL > 0 { message.TTL = time.Duration( body.TTL ) * time.Second }
	if body.Retry > 0 {
		message.RepeatEvery = max( time.Duration( body.Retry ) * time.Second , repeatEveryMin )
	}
	if body.Expire > 0 {
		message.RepeatFor = min( time.Duration( body.Expire ) * time.Second , repeatForMax )
	}
	return
}

// sendMessage is the notification API. Holding an app token and a user or group
// key is the whole permission, so it takes no session and no CSRF token: nothing
// about the request is ambient, and a forged one has neither to send.
//
// The token names the instance the message is sent in, and the user or group key
// is looked up there and nowhere else. A token naming an instance that is not
// there gets the same answer as a wrong one.
//
// The body is read here rather than declared, because it may be a form, and a
// field this server does not know is ignored instead of refused.
//
// @route("POST /api/v1/messages", summary="Send a notification",
//     tag="Send", access=PUBLIC, body_type="application/json", errors=(400,),
//     description="Needs no sign-in: token is an app's token (or send it as Authorization: Bearer) and "
//         "user is a user key or a group key. JSON or a form, with Pushover's field names: token, user, "
//         "message (required, up to 1024 characters), title (250), url (512), url_title (100), priority "
//         "(-2 to 2), ttl (seconds), and for priority 2 retry and expire (seconds). Other fields are "
//         "ignored. A refusal also carries status 0 and errors, a list of one.",
// )
func ( handlers *Handlers ) sendMessage( c fiber.Ctx , in *apidoc.None ) ( reply *sendReply , err error ) {
	var body sendRequest
	if c.Bind().Body( &body ) != nil {
		err = sendRefused( "malformed request body" )
		return
	}
	token := strings.TrimSpace( body.Token )
	if token == "" { token = bearerToken( c ) }

	store , bind_err := handlers.Guard.Bind( c , token )
	if bind_err != nil {
		err = sendRefused( models.ErrAppToken.Error() )
		return
	}
	app , auth_err := models.AuthenticateAppToken( store , token )
	if auth_err != nil {
		err = sendRefused( models.ErrAppToken.Error() )
		return
	}
	handlers.Guard.NoteLegacy( "key" , token )

	user_ids , recipient_err := models.ResolveRecipient( store , strings.TrimSpace( body.User ) )
	if errors.Is( recipient_err , models.ErrRecipient ) {
		err = sendRefused( recipient_err.Error() )
		return
	}
	if recipient_err != nil {
		err = recipient_err
		return
	}
	message , refusal := body.outgoing()
	if refusal != "" {
		err = sendRefused( refusal )
		return
	}

	request_id , reached , err := models.EnqueueMessage( store , app , user_ids , message )
	if err != nil { return }
	if handlers.Push != nil { handlers.Push.Nudge() }
	handlers.tellInboxes( c , reached... )
	reply = &sendReply{ Status: 1 , Request: request_id }
	return
}

// sendMessageAsPushover is the same at the address Pushover's clients post to.
//
// @route("POST /1/messages.json", summary="Send a notification, at Pushover's address",
//     tag="Send", access=PUBLIC, body_type="application/x-www-form-urlencoded", errors=(400,),
//     description="The same as POST /api/v1/messages, for a script that only lets you change the host.",
// )
func ( handlers *Handlers ) sendMessageAsPushover( c fiber.Ctx , in *apidoc.None ) ( reply *sendReply , err error ) {
	reply , err = handlers.sendMessage( c , in )
	return
}
