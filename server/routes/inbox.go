package routes

import (
	errors "errors"
	strconv "strconv"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	models "ipb/server/models"
	security "ipb/server/security"
	stream "ipb/server/stream"
)

// inboxStreamLimit is how many pages one person can have listening at once.
const inboxStreamLimit = 8

// inboxHub names one person's hub in InboxStreams. There is one per person,
// because a hub tells everyone on it and a new message is nobody else's
// business, and the scope is part of the name because account ids repeat from
// one instance to the next. Hubs carry only "changed": the page asks for what
// is new the usual way, through the same checks as any read.
func inboxHub( scope string , user_id uint64 ) ( key string ) {
	key = scope + "/" + strconv.FormatUint( user_id , 10 )
	return
}

// tellInboxes lets each person's open pages know their inbox changed.
func ( handlers *Handlers ) tellInboxes( c fiber.Ctx , user_ids ...uint64 ) {
	scope := security.ScopeFrom( c )
	for _ , user_id := range user_ids {
		handlers.InboxStreams.Publish( inboxHub( scope , user_id ) , "changed" , "1" )
	}
}

// inboxIDPath is one of your own messages, under /api/inbox/{item_id}.
type inboxIDPath struct {
	ItemID string `json:"item_id" path:"item_id" jsonschema_description:"The message's id, from GET /api/inbox."`
}

type inboxRow struct {
	ID        string    `json:"id"`
	AppID     string    `json:"app_id"`
	AppName   string    `json:"app_name"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	URL       string    `json:"url"`
	URLTitle  string    `json:"url_title"`
	Priority  int       `json:"priority" jsonschema_description:"-2 to 2, as it was sent."`
	CreatedAt time.Time `json:"created_at"`
	Read      bool      `json:"read"`
}

func ( inboxRow ) APIName() ( name string ) { name = "InboxMessage"; return }

func newInboxRow( item *models.InboxItem ) ( row inboxRow ) {
	row = inboxRow{
		ID:        item.ID,
		AppID:     item.AppID,
		AppName:   item.AppName,
		Title:     item.Title,
		Body:      item.Body,
		URL:       item.URL,
		URLTitle:  item.URLTitle,
		Priority:  item.Priority,
		CreatedAt: item.CreatedAt,
		Read:      item.ReadAt != nil,
	}
	return
}

type listInboxRequest struct {
	Page
	App string `json:"app,omitempty" query:"app" jsonschema_description:"Only messages from the app with this id."`
	Q   string `json:"q,omitempty" query:"q" jsonschema_description:"Keep messages whose title, text or app name contains this, in any case."`
}

type inboxReply struct {
	Items []inboxRow `json:"items"`
	Paged
}

// @route("GET /api/inbox", summary="Your messages",
//     tag="Inbox",
//     description="Every message sent to you, newest first, a page at a time. next is the offset of the "
//         "following page, or null on the last one.",
//     mcp="inbox_list", read_only=True,
// )
func ( handlers *Handlers ) listInbox( c fiber.Ctx , in *listInboxRequest ) ( reply *inboxReply , err error ) {
	items , err := models.ListInbox( handlers.store( c ) , security.UserFrom( c ).ID , in.App )
	if err != nil { return }
	rows := []inboxRow{}
	for _ , item := range items {
		rows = append( rows , newInboxRow( item ) )
	}
	reply = &inboxReply{}
	reply.Items , reply.Paged = cutPage( matchRows( rows , in.Q , "title" , "body" , "app_name" ) , in.Page )
	return
}

type unreadReply struct {
	Unread int `json:"unread"`
}

// getInboxUnread is the number for the Home Screen icon.
//
// @route("GET /api/inbox/unread", summary="How many messages are unread",
//     tag="Inbox",
//     description="The number on the Home Screen icon.",
//     mcp="inbox_unread", read_only=True,
// )
func ( handlers *Handlers ) getInboxUnread( c fiber.Ctx , in *apidoc.None ) ( reply *unreadReply , err error ) {
	unread , err := models.UnreadCount( handlers.store( c ) , security.UserFrom( c ).ID )
	if err != nil { return }
	reply = &unreadReply{ Unread: unread }
	return
}

// streamInbox is what makes a sound play while iPB is open. It is a stream of
// its own rather than a topic of /api/changes, which tells a whole instance.
//
// @route("GET /api/inbox/stream", summary="Hear when your inbox changes",
//     tag="Inbox", access=SESSION_ONLY, reply_type="text/event-stream",
// )
func ( handlers *Handlers ) streamInbox( c fiber.Ctx , in *apidoc.None ) ( err error ) {
	// Copied now: the check runs after this request has ended.
	raw := c.Cookies( handlers.cfg().SessionCookieName() )
	scope , user_id := security.ScopeFrom( c ) , security.UserFrom( c ).ID
	err = stream.Serve( c , handlers.InboxStreams.For( inboxHub( scope , user_id ) ) , func() bool {
		return handlers.Guard.StillUser( raw , scope , user_id )
	} )
	return
}

// inboxChanged is how every change to an inbox answers.
func ( handlers *Handlers ) inboxChanged( c fiber.Ctx , change_err error ) ( reply *okReply , err error ) {
	switch {
	case change_err == nil:
		handlers.tellInboxes( c , security.UserFrom( c ).ID )
		reply = &okReply{ Ok: true }
	case errors.Is( change_err , models.ErrInboxGone ):
		err = refuse( fiber.StatusNotFound , "no such message" )
	default:
		err = change_err
	}
	return
}

// @route("POST /api/inbox/{item_id}/read", summary="Mark a message read",
//     tag="Inbox", access=SESSION_ONLY,
// )
func ( handlers *Handlers ) readInboxItem( c fiber.Ctx , in *inboxIDPath ) ( reply *okReply , err error ) {
	reply , err = handlers.inboxChanged( c , models.MarkInboxRead( handlers.store( c ) , security.UserFrom( c ).ID , in.ItemID ) )
	return
}

// @route("POST /api/inbox/read-all", summary="Mark every message read",
//     tag="Inbox", access=SESSION_ONLY,
// )
func ( handlers *Handlers ) readAllInbox( c fiber.Ctx , in *apidoc.None ) ( reply *okReply , err error ) {
	reply , err = handlers.inboxChanged( c , models.MarkAllInboxRead( handlers.store( c ) , security.UserFrom( c ).ID ) )
	return
}

// @route("POST /api/inbox/{item_id}/delete", summary="Delete a message",
//     tag="Inbox", access=SESSION_ONLY,
// )
func ( handlers *Handlers ) deleteInboxItem( c fiber.Ctx , in *inboxIDPath ) ( reply *okReply , err error ) {
	reply , err = handlers.inboxChanged( c , models.DeleteInboxItem( handlers.store( c ) , security.UserFrom( c ).ID , in.ItemID ) )
	return
}

// @route("POST /api/inbox/{item_id}/restore", summary="Bring back a deleted message",
//     tag="Inbox", access=SESSION_ONLY, errors=(409,),
// )
func ( handlers *Handlers ) restoreInboxItem( c fiber.Ctx , in *inboxIDPath ) ( reply *okReply , err error ) {
	restore_err := models.RestoreInboxItem( handlers.store( c ) , security.UserFrom( c ).ID , in.ItemID )
	if restore_err != nil && errors.Is( restore_err , models.ErrInboxGone ) == false {
		err = restoreRefusal( restore_err )
		return
	}
	reply , err = handlers.inboxChanged( c , restore_err )
	return
}
