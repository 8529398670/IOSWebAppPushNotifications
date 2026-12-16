package routes

import (
	bytes "bytes"
	fs "io/fs"
	url "net/url"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	encryption "ipb/server/encryption"
	logs "ipb/server/logs"
	models "ipb/server/models"
	push "ipb/server/push"
	security "ipb/server/security"
)

// Notifications: devices, keys, and getting iPB onto a Home Screen. The apps,
// groups, inbox and send routes are in their own files.
//
// Changing anything here takes a browser session. A script's way in is the send
// route and nothing else.

// testPushTTL is how long a push service holds a test it cannot deliver.
const testPushTTL = time.Hour

// installPrefix is where an install link opens. /i/ is an instance's sign-in
// address. server/logs/redact.go keeps what follows it out of the log.
const installPrefix = "/install/"

// plainManifest is the line every page links the manifest with (index.html).
const plainManifest = `href="/manifest.webmanifest"`

// ShowInstallPage is the app itself, linking the manifest that carries this
// link's sign-in. Nothing is redeemed by opening it, for the same reason as
// ShowLoginPage.
func ( handlers *Handlers ) ShowInstallPage( c fiber.Ctx ) ( err error ) {
	page , read_err := fs.ReadFile( handlers.Static.FS() , "index.html" )
	if read_err != nil {
		err = serverError( c , read_err )
		return
	}
	own_manifest := `href="` + installPrefix + url.PathEscape( c.Params( "credential" ) ) + `/manifest.webmanifest"`
	c.Set( fiber.HeaderReferrerPolicy , "no-referrer" )
	c.Set( fiber.HeaderCacheControl , "no-store, private" )
	c.Set( fiber.HeaderContentType , fiber.MIMETextHTMLCharsetUTF8 )
	err = c.Send( bytes.Replace( page , []byte( plainManifest ) , []byte( own_manifest ) , 1 ) )
	return
}

// GetManifest is what iOS keeps when iPB is added to a Home Screen. The one from
// an install link differs only in start_url, which carries the one-time
// credential to the first launch. Its id is the same, so adding iPB twice
// replaces rather than adds.
func ( handlers *Handlers ) GetManifest( c fiber.Ctx ) ( err error ) {
	start_url := "/"
	if credential := c.Params( "credential" ); credential != "" {
		start_url += "?credential=" + url.QueryEscape( credential )
	}
	name := handlers.Language.Get( "app.title" )
	c.Set( fiber.HeaderCacheControl , "no-store" )
	err = c.JSON( fiber.Map{
		"id":               "/",
		"name":             name,
		"short_name":       name,
		"start_url":        start_url,
		"scope":            "/",
		"display":          "standalone",
		"theme_color":      "#ffffff",
		"background_color": "#ffffff",
		"icons": []fiber.Map{
			{ "src": "/icon-192.png" , "sizes": "192x192" , "type": "image/png" , "purpose": "any" },
			{ "src": "/icon-512.png" , "sizes": "512x512" , "type": "image/png" , "purpose": "any" },
		},
	} , "application/manifest+json" )
	return
}

type pushKeyReply struct {
	PublicKey string `json:"public_key" jsonschema_description:"The VAPID public key, for pushManager.subscribe."`
}

// getPushKey is the public half of the VAPID pair, which a browser needs in
// order to subscribe.
//
// @route("GET /api/push/key", summary="The key a browser subscribes with",
//     tag="Notifications", mcp_http="Only a browser's pushManager.subscribe can use it.",
// )
func ( handlers *Handlers ) getPushKey( c fiber.Ctx , in *apidoc.None ) ( reply *pushKeyReply , err error ) {
	public_key , _ , err := models.LoadVAPIDKeys( handlers.store( c ) )
	if err != nil { return }
	reply = &pushKeyReply{ PublicKey: public_key }
	return
}

// deviceRow picks the fields by hand: an endpoint is a credential for reaching
// that device, so it never goes back to a page.
type deviceRow struct {
	ID        string    `json:"id"`
	UserAgent string    `json:"user_agent"`
	CreatedAt time.Time `json:"created_at"`
}

func ( deviceRow ) APIName() ( name string ) { name = "Device"; return }

type pushMeReply struct {
	UserKey string      `json:"user_key" jsonschema_description:"What a send's user field takes to reach you. It cannot send by itself."`
	Devices []deviceRow `json:"devices"`
}

// getPushMe is the Notifications screen: this person's key and devices.
//
// @route("GET /api/push/me", summary="Your user key and devices",
//     tag="Notifications",
//     description="The key a send's user field takes to reach you, and the phones and browsers that get your "
//         "notifications.",
//     mcp="push_me", read_only=True,
// )
func ( handlers *Handlers ) getPushMe( c fiber.Ctx , in *apidoc.None ) ( reply *pushMeReply , err error ) {
	user_id := security.UserFrom( c ).ID
	prefs , err := models.GetPushPrefs( handlers.store( c ) , user_id )
	if err != nil { return }
	subscriptions , err := models.PushSubscriptionsFor( handlers.store( c ) , user_id )
	if err != nil { return }
	devices := []deviceRow{}
	for _ , subscription := range subscriptions {
		devices = append( devices , deviceRow{ ID: subscription.ID , UserAgent: subscription.UserAgent , CreatedAt: subscription.CreatedAt } )
	}
	reply = &pushMeReply{ UserKey: prefs.UserKey , Devices: devices }
	return
}

type subscriptionKeys struct {
	P256dh string `json:"p256dh"`
	Auth   string `json:"auth"`
}

type subscribeRequest struct {
	Endpoint string           `json:"endpoint"`
	Keys     subscriptionKeys `json:"keys"`
}

// subscribePush stores what a browser got from pushManager.subscribe.
//
// @route("POST /api/push/subscribe", summary="Turn notifications on for this device",
//     tag="Notifications", access=SESSION_ONLY,
// )
func ( handlers *Handlers ) subscribePush( c fiber.Ctx , in *subscribeRequest ) ( reply *okReply , err error ) {
	if push.AllowedEndpoint( in.Endpoint ) == false {
		err = refuse( fiber.StatusBadRequest , "that is not a known push service" )
		return
	}
	// Sealing a test message is the real check of the keys.
	if _ , seal_err := encryption.WebPushEncrypt( []byte( "check" ) , in.Keys.P256dh , in.Keys.Auth ); seal_err != nil {
		err = refuse( fiber.StatusBadRequest , "those subscription keys are not valid" )
		return
	}
	subscription := &models.PushSubscription{
		UserID:    security.UserFrom( c ).ID,
		Endpoint:  in.Endpoint,
		P256dh:    in.Keys.P256dh,
		Auth:      in.Keys.Auth,
		UserAgent: logs.Truncate( c.Get( fiber.HeaderUserAgent ) , models.SubscriptionUserAgentMax ),
	}
	if err = models.SavePushSubscription( handlers.store( c ) , subscription ); err != nil { return }
	handlers.audit( c , logs.KindAdmin , "device subscribed" , nil )
	reply = &okReply{ Ok: true }
	return
}

type unsubscribeRequest struct {
	Endpoint string `json:"endpoint"`
}

// unsubscribePush is signing out on a device: it stops pushes to it.
//
// @route("POST /api/push/unsubscribe", summary="Turn notifications off for this device",
//     tag="Notifications", access=SESSION_ONLY, errors=(404,),
// )
func ( handlers *Handlers ) unsubscribePush( c fiber.Ctx , in *unsubscribeRequest ) ( reply *okReply , err error ) {
	reply , err = handlers.removeDevice( c , models.SubscriptionID( in.Endpoint ) )
	return
}

type deviceIDPath struct {
	DeviceID string `json:"device_id" path:"device_id" jsonschema_description:"The device's id, from GET /api/push/me."`
}

// @route("POST /api/push/devices/{device_id}/delete", summary="Stop notifications to one of your devices",
//     tag="Notifications", access=SESSION_ONLY,
// )
func ( handlers *Handlers ) deleteDevice( c fiber.Ctx , in *deviceIDPath ) ( reply *okReply , err error ) {
	reply , err = handlers.removeDevice( c , in.DeviceID )
	return
}

func ( handlers *Handlers ) removeDevice( c fiber.Ctx , device_id string ) ( reply *okReply , err error ) {
	found , get_err := models.GetPushSubscription( handlers.store( c ) , device_id )
	if get_err != nil || found.UserID != security.UserFrom( c ).ID {
		err = refuse( fiber.StatusNotFound , "no such device" )
		return
	}
	if err = models.DeletePushSubscription( handlers.store( c ) , device_id ); err != nil { return }
	handlers.audit( c , logs.KindAdmin , "device removed" , nil )
	reply = &okReply{ Ok: true }
	return
}

type userKeyReply struct {
	UserKey string `json:"user_key"`
}

// @route("POST /api/push/rotate-key", summary="Replace your user key",
//     tag="Notifications", access=SESSION_ONLY,
//     description="The old key stops working at once.",
// )
func ( handlers *Handlers ) rotateMyKey( c fiber.Ctx , in *apidoc.None ) ( reply *userKeyReply , err error ) {
	key , err := models.RotateUserKey( handlers.store( c ) , security.UserFrom( c ).ID )
	if err != nil { return }
	handlers.audit( c , logs.KindAdmin , "user key rotated" , nil )
	reply = &userKeyReply{ UserKey: key }
	return
}

type testPushResult struct {
	Status int    `json:"status" jsonschema_description:"What the push service answered, or 0 if it could not be reached."`
	Reason string `json:"reason"`
}

type testPushReply struct {
	Results []testPushResult `json:"results" jsonschema_description:"One per device."`
}

// sendTestPush sends to the caller's own devices straight away and reports
// exactly what each push service said, which is what makes a refusal something
// a person can see. It leaves nothing in the inbox.
//
// @route("POST /api/push/test", summary="Send a test to your devices",
//     tag="Notifications", access=SESSION_ONLY,
// )
func ( handlers *Handlers ) sendTestPush( c fiber.Ctx , in *apidoc.None ) ( reply *testPushReply , err error ) {
	subscriptions , err := models.PushSubscriptionsFor( handlers.store( c ) , security.UserFrom( c ).ID )
	if err != nil { return }
	cfg := handlers.cfg()
	public_key , private_key , err := models.LoadVAPIDKeys( handlers.store( c ) )
	if err != nil { return }
	payload , err := push.Payload( push.Notification{
		Title:    handlers.Language.Get( "app.title" ),
		Body:     handlers.Language.Get( "notifications.test_body" ),
		Navigate: cfg.URL + "/notifications",
	} )
	if err != nil { return }

	sender := &push.Sender{ PublicKey: public_key , PrivateKey: private_key , Subject: cfg.Push.Subject , Client: push.NewClient() }
	results := []testPushResult{}
	for _ , subscription := range subscriptions {
		result , send_err := sender.Send( subscription , payload , testPushTTL , "normal" )
		if send_err != nil {
			cause := push.Cause( send_err )
			handlers.audit( c , logs.KindAdmin , "push send failed" , fiber.Map{ "cause": cause } )
			results = append( results , testPushResult{ Reason: cause } )
			continue
		}
		if result.Gone {
			if err = models.DeletePushSubscription( handlers.store( c ) , subscription.ID ); err != nil { return }
		}
		results = append( results , testPushResult{ Status: result.Status , Reason: result.Reason } )
	}
	reply = &testPushReply{ Results: results }
	return
}

type installLinkReply struct {
	InstallPath      string `json:"install_path"`
	ExpiresInSeconds int    `json:"expires_in_seconds"`
}

// createInstallLink makes the link a person opens in Safari to add iPB to their
// Home Screen. The credential signs the new install in, for an iOS that does
// not carry Safari's cookies over, and it is a login, so it needs a session.
//
// @route("POST /api/push/install-link", summary="Make a link for adding iPB to your Home Screen",
//     tag="Notifications", access=SESSION_ONLY,
//     description="It signs in as you, once.",
// )
func ( handlers *Handlers ) createInstallLink( c fiber.Ctx , in *apidoc.None ) ( reply *installLinkReply , err error ) {
	cfg := handlers.cfg()
	credential , err := models.IssueInstallToken( handlers.store( c ) , security.UserFrom( c ).ID , cfg.LoginTokenTTL )
	if err != nil { return }
	handlers.audit( c , logs.KindAuth , "install link created" , nil )
	reply = &installLinkReply{ InstallPath: installPrefix + credential + "/" , ExpiresInSeconds: int( cfg.LoginTokenTTL.Seconds() ) }
	return
}

type recipientKeyRow struct {
	ID          uint64 `json:"id"`
	DisplayName string `json:"display_name"`
	UserKey     string `json:"user_key"`
}

func ( recipientKeyRow ) APIName() ( name string ) { name = "RecipientKey"; return }

type listRecipientKeysRequest struct {
	Page
	Q string `json:"q,omitempty" query:"q" jsonschema_description:"Keep people whose name contains this, in any case."`
}

type recipientKeysReply struct {
	People []recipientKeyRow `json:"people"`
	Paged
}

// listRecipientKeys is everyone's user key, for an admin writing a script that
// should reach a particular person. A key alone cannot send anything.
//
// @route("GET /api/admin/recipient-keys", summary="Everyone's user key",
//     tag="Notifications", role=ADMIN,
//     description="What a send's user field takes to reach each person, a page at a time.",
//     mcp="admin_recipient_keys", read_only=True,
// )
func ( handlers *Handlers ) listRecipientKeys( c fiber.Ctx , in *listRecipientKeysRequest ) ( reply *recipientKeysReply , err error ) {
	users , err := models.ListUsers( handlers.store( c ) )
	if err != nil { return }
	rows := []recipientKeyRow{}
	for _ , user := range users {
		prefs , prefs_err := models.GetPushPrefs( handlers.store( c ) , user.ID )
		if prefs_err != nil {
			err = prefs_err
			return
		}
		rows = append( rows , recipientKeyRow{ ID: user.ID , DisplayName: user.DisplayName , UserKey: prefs.UserKey } )
	}
	reply = &recipientKeysReply{}
	reply.People , reply.Paged = cutPage( matchRows( rows , in.Q , "display_name" ) , in.Page )
	return
}
