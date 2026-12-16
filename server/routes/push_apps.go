package routes

import (
	bytes "bytes"
	errors "errors"
	image "image"
	_ "image/png"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	db "ipb/server/db"
	logs "ipb/server/logs"
	models "ipb/server/models"
	security "ipb/server/security"
)

const (
	iconBytesMax = 512 * 1024
	iconSideMax  = 1024
	// soundBytesMax stays under server.body_limit, which a raw upload has to
	// fit, and a notification sound has no need of more.
	soundBytesMax = 900 * 1024
)

// appIDPath is the app a route under /api/apps/{app_id} acts on.
type appIDPath struct {
	AppID string `json:"app_id" path:"app_id" jsonschema_description:"The app's id, from GET /api/apps."`
}

// appRow picks fields by hand, so the token hash cannot reach a response.
type appRow struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	OwnerName    string    `json:"owner_name"`
	HasIcon      bool      `json:"has_icon"`
	HasSound     bool      `json:"has_sound"`
	MediaVersion int       `json:"media_version" jsonschema_description:"Changes with the icon or sound."`
	Muted        bool      `json:"muted" jsonschema_description:"Whether you have muted it."`
	CanManage    bool      `json:"can_manage"`
	CreatedAt    time.Time `json:"created_at"`
}

func ( appRow ) APIName() ( name string ) { name = "App"; return }

func newAppRow( app *models.PushApp , prefs *models.PushPrefs , actor *security.Actor , owners map[uint64]string ) ( row appRow ) {
	row = appRow{
		ID:           app.ID,
		Name:         app.Name,
		OwnerName:    owners[ app.OwnerID ],
		HasIcon:      app.HasIcon,
		HasSound:     app.HasSound,
		MediaVersion: app.MediaVersion,
		Muted:        prefs.Muted( app.ID ),
		CanManage:    canManageApp( app , actor ),
		CreatedAt:    app.CreatedAt,
	}
	return
}

func canManageApp( app *models.PushApp , actor *security.Actor ) ( result bool ) {
	result = app.OwnerID == actor.User.ID || actor.IsAdmin()
	return
}

func ( handlers *Handlers ) userNames( c fiber.Ctx ) ( names map[uint64]string , err error ) {
	users , err := models.ListUsers( handlers.store( c ) )
	if err != nil { return }
	names = map[uint64]string{}
	for _ , user := range users {
		names[ user.ID ] = user.DisplayName
	}
	return
}

type listAppsRequest struct {
	Page
	Q string `json:"q,omitempty" query:"q" jsonschema_description:"Keep apps whose name or owner contains this, in any case."`
}

type appsReply struct {
	Apps []appRow `json:"apps"`
	Paged
}

// listApps is every app, because anyone may need to find one to mute it.
//
// @route("GET /api/apps", summary="Apps that send notifications",
//     tag="Apps",
//     description="Every app, by name, a page at a time. Tokens are never listed.",
//     mcp="apps_list", read_only=True,
// )
func ( handlers *Handlers ) listApps( c fiber.Ctx , in *listAppsRequest ) ( reply *appsReply , err error ) {
	actor := security.ActorFrom( c )
	apps , err := models.ListPushApps( handlers.store( c ) )
	if err != nil { return }
	prefs , err := models.GetPushPrefs( handlers.store( c ) , actor.User.ID )
	if err != nil { return }
	owners , err := handlers.userNames( c )
	if err != nil { return }
	rows := []appRow{}
	for _ , app := range apps {
		rows = append( rows , newAppRow( app , prefs , actor , owners ) )
	}
	reply = &appsReply{}
	reply.Apps , reply.Paged = cutPage( matchRows( rows , in.Q , "name" , "owner_name" ) , in.Page )
	return
}

type appNameBody struct {
	Name string `json:"name" jsonschema_description:"1-60 characters. It leads every notification's title."`
}

type createdAppReply struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Token string `json:"token" jsonschema_description:"Shown in this response only."`
}

// appRefusal answers each way an app's change can be refused.
func appRefusal( cause error ) ( err error ) {
	switch {
	case errors.Is( cause , models.ErrPushAppGone ):
		err = refuse( fiber.StatusNotFound , "no such app" )
	case errors.Is( cause , models.ErrPushAppName ):
		err = refuse( fiber.StatusBadRequest , cause.Error() )
	default:
		err = cause
	}
	return
}

// createApp answers with the token, the only time it is shown.
//
// @route("POST /api/apps", summary="Make an app", tag="Apps", access=SESSION_ONLY)
func ( handlers *Handlers ) createApp( c fiber.Ctx , in *appNameBody ) ( reply *createdAppReply , err error ) {
	app , token , create_err := models.CreatePushApp( handlers.store( c ) , security.UserFrom( c ).ID , in.Name )
	if create_err != nil {
		err = appRefusal( create_err )
		return
	}
	handlers.audit( c , logs.KindAdmin , "app created" , fiber.Map{ "app_id": app.ID , "name": app.Name } )
	reply = &createdAppReply{ ID: app.ID , Name: app.Name , Token: token }
	return
}

// managedApp loads an app for someone allowed to change it. Someone else gets
// the same 404 as an app that is not there.
func ( handlers *Handlers ) managedApp( c fiber.Ctx , app_id string ) ( app *models.PushApp , err error ) {
	found , get_err := models.GetPushApp( handlers.store( c ) , app_id )
	if get_err != nil {
		err = appRefusal( get_err )
		return
	}
	if canManageApp( found , security.ActorFrom( c ) ) == false {
		err = appRefusal( models.ErrPushAppGone )
		return
	}
	app = found
	return
}

type renameAppRequest struct {
	appIDPath
	appNameBody
}

// @route("POST /api/apps/{app_id}/rename", summary="Rename an app", tag="Apps", access=SESSION_ONLY)
func ( handlers *Handlers ) renameApp( c fiber.Ctx , in *renameAppRequest ) ( reply *okReply , err error ) {
	app , err := handlers.managedApp( c , in.AppID )
	if err != nil { return }
	if rename_err := models.RenamePushApp( handlers.store( c ) , app.ID , in.Name ); rename_err != nil {
		err = appRefusal( rename_err )
		return
	}
	handlers.audit( c , logs.KindAdmin , "app renamed" , fiber.Map{ "app_id": app.ID } )
	reply = &okReply{ Ok: true }
	return
}

type appTokenReply struct {
	Token string `json:"token" jsonschema_description:"Shown in this response only."`
}

// @route("POST /api/apps/{app_id}/rotate-token", summary="Replace an app's token",
//     tag="Apps", access=SESSION_ONLY,
//     description="The old token stops working at once.",
// )
func ( handlers *Handlers ) rotateAppToken( c fiber.Ctx , in *appIDPath ) ( reply *appTokenReply , err error ) {
	app , err := handlers.managedApp( c , in.AppID )
	if err != nil { return }
	token , rotate_err := models.RotatePushAppToken( handlers.store( c ) , app.ID )
	if rotate_err != nil {
		err = appRefusal( rotate_err )
		return
	}
	handlers.audit( c , logs.KindAdmin , "app token rotated" , fiber.Map{ "app_id": app.ID } )
	reply = &appTokenReply{ Token: token }
	return
}

// @route("POST /api/apps/{app_id}/delete", summary="Delete an app",
//     tag="Apps", access=SESSION_ONLY,
//     description="Its token stops working at once. Messages it sent stay in people's inboxes.",
// )
func ( handlers *Handlers ) deleteApp( c fiber.Ctx , in *appIDPath ) ( reply *okReply , err error ) {
	app , err := handlers.managedApp( c , in.AppID )
	if err != nil { return }
	if delete_err := models.DeletePushApp( handlers.store( c ) , app.ID , security.UserFrom( c ).ID ); delete_err != nil {
		err = appRefusal( delete_err )
		return
	}
	handlers.audit( c , logs.KindAdmin , "app deleted" , fiber.Map{ "app_id": app.ID } )
	reply = &okReply{ Ok: true }
	return
}

// @route("POST /api/apps/{app_id}/restore", summary="Bring back a deleted app",
//     tag="Apps", access=SESSION_ONLY, errors=(409,),
// )
func ( handlers *Handlers ) restoreApp( c fiber.Ctx , in *appIDPath ) ( reply *okReply , err error ) {
	actor := security.ActorFrom( c )
	restore_err := models.RestorePushApp( handlers.store( c ) , in.AppID , actor.User.ID , actor.IsAdmin() )
	switch {
	case errors.Is( restore_err , models.ErrPushAppGone ):
		err = appRefusal( restore_err )
	case restore_err != nil:
		err = restoreRefusal( restore_err )
	default:
		reply = &okReply{ Ok: true }
	}
	return
}

type muteAppRequest struct {
	appIDPath
	Muted bool `json:"muted"`
}

// muteApp is each person's own switch, whoever made the app.
//
// @route("POST /api/apps/{app_id}/mute", summary="Mute an app for yourself",
//     tag="Apps", access=SESSION_ONLY,
//     description="Its messages still reach your inbox, with no push.",
// )
func ( handlers *Handlers ) muteApp( c fiber.Ctx , in *muteAppRequest ) ( reply *okReply , err error ) {
	app , get_err := models.GetPushApp( handlers.store( c ) , in.AppID )
	if get_err != nil {
		err = appRefusal( get_err )
		return
	}
	if err = models.SetAppMuted( handlers.store( c ) , security.UserFrom( c ).ID , app.ID , in.Muted ); err != nil { return }
	reply = &okReply{ Ok: true }
	return
}

// sendAppMedia answers with an app's icon or sound.
func ( handlers *Handlers ) sendAppMedia( c fiber.Ctx , app_id string , kind string ) ( err error ) {
	media , get_err := models.GetPushAppMedia( handlers.store( c ) , app_id , kind )
	if errors.Is( get_err , db.ErrNotFound ) {
		err = notFound( c , "not found" )
		return
	}
	if get_err != nil {
		err = serverError( c , get_err )
		return
	}
	c.Set( fiber.HeaderContentType , media.ContentType )
	// The page asks with the app's media_version, so a change is a new URL.
	c.Set( fiber.HeaderCacheControl , "private, max-age=86400" )
	err = c.Send( media.Data )
	return
}

// appMediaPath takes the app's media_version too, which the page adds so that a
// changed icon or sound is a new address.
type appMediaPath struct {
	appIDPath
	V string `json:"v,omitempty" query:"v" jsonschema_description:"Ignored. The page sends media_version, so a change is a new address."`
}

// @route("GET /api/apps/{app_id}/icon", summary="An app's icon",
//     tag="Apps", reply_type="image/png",
//     mcp_http="Image bytes: MCP messages are JSON. GET it with the same key.",
// )
func ( handlers *Handlers ) getAppIcon( c fiber.Ctx , in *appMediaPath ) ( err error ) {
	err = handlers.sendAppMedia( c , in.AppID , models.MediaIcon )
	return
}

// @route("GET /api/apps/{app_id}/sound", summary="An app's sound",
//     tag="Apps", reply_type="audio/*",
//     mcp_http="Sound bytes: MCP messages are JSON. GET it with the same key.",
// )
func ( handlers *Handlers ) getAppSound( c fiber.Ctx , in *appMediaPath ) ( err error ) {
	err = handlers.sendAppMedia( c , in.AppID , models.MediaSound )
	return
}

// sniffSound names the formats Safari can decode, from the bytes rather than
// what the upload claims.
func sniffSound( data []byte ) ( content_type string ) {
	switch {
	case len( data ) < 12:
	case bytes.HasPrefix( data , []byte( "ID3" ) ) || ( data[ 0 ] == 0xFF && data[ 1 ] & 0xE0 == 0xE0 ):
		content_type = "audio/mpeg"
	case bytes.HasPrefix( data , []byte( "RIFF" ) ) && string( data[ 8:12 ] ) == "WAVE":
		content_type = "audio/wav"
	case string( data[ 4:8 ] ) == "ftyp":
		content_type = "audio/mp4"
	case bytes.HasPrefix( data , []byte( "FORM" ) ) && string( data[ 8:12 ] ) == "AIFF":
		content_type = "audio/aiff"
	case bytes.HasPrefix( data , []byte( "caff" ) ):
		content_type = "audio/x-caf"
	}
	return
}

// validIcon decodes the header, so what is stored is a PNG of a sensible size
// whatever the upload claimed. The browser has already made it square.
func validIcon( data []byte ) ( ok bool ) {
	config , format , err := image.DecodeConfig( bytes.NewReader( data ) )
	ok = err == nil && format == "png" && config.Width <= iconSideMax && config.Height <= iconSideMax
	return
}

// putMedia stores a raw upload, which carries its CSRF token in a header, like
// a file's pieces. An empty body clears it.
func ( handlers *Handlers ) putMedia( c fiber.Ctx , app_id string , kind string , limit int , check func( []byte ) string ) ( reply *okReply , err error ) {
	app , err := handlers.managedApp( c , app_id )
	if err != nil { return }

	data := bytes.Clone( c.Body() )
	content_type := ""
	if len( data ) > 0 {
		if len( data ) > limit {
			err = refuse( fiber.StatusBadRequest , "that file is too big: keep it under 900 KB" )
			return
		}
		if content_type = check( data ); content_type == "" {
			err = refuse( fiber.StatusBadRequest , "that file type is not supported: use MP3, M4A, WAV, AIFF or CAF for a sound, PNG for an icon" )
			return
		}
	}
	if set_err := models.SetPushAppMedia( handlers.store( c ) , app.ID , kind , content_type , data ); set_err != nil {
		err = appRefusal( set_err )
		return
	}
	handlers.audit( c , logs.KindAdmin , "app " + kind + " changed" , fiber.Map{ "app_id": app.ID } )
	reply = &okReply{ Ok: true }
	return
}

// @route("POST /api/apps/{app_id}/icon", summary="Set an app's icon",
//     tag="Apps", access=SESSION_ONLY, body_type="image/png",
//     description="The body is the PNG, at most 1024 pixels a side and 512 KB; an empty one removes the icon. "
//         "The csrf token goes in the X-CSRF-Token header.",
// )
func ( handlers *Handlers ) putAppIcon( c fiber.Ctx , in *appIDPath ) ( reply *okReply , err error ) {
	reply , err = handlers.putMedia( c , in.AppID , models.MediaIcon , iconBytesMax , func( data []byte ) ( content_type string ) {
		if validIcon( data ) { content_type = "image/png" }
		return
	} )
	return
}

// @route("POST /api/apps/{app_id}/sound", summary="Set an app's sound",
//     tag="Apps", access=SESSION_ONLY, body_type="application/octet-stream",
//     description="The body is an MP3, M4A, WAV, AIFF or CAF file of at most 900 KB; an empty one removes the "
//         "sound. The csrf token goes in the X-CSRF-Token header.",
// )
func ( handlers *Handlers ) putAppSound( c fiber.Ctx , in *appIDPath ) ( reply *okReply , err error ) {
	reply , err = handlers.putMedia( c , in.AppID , models.MediaSound , soundBytesMax , sniffSound )
	return
}
