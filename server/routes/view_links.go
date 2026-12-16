package routes

import (
	errors "errors"
	strings "strings"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	db "ipb/server/db"
	logs "ipb/server/logs"
	models "ipb/server/models"
	security "ipb/server/security"
)

// View links (portal contract capability view_links, spec AUTH-62..68): a
// link that opens one account read-only, with no sign-in. See
// models/view_link.go.

type viewLinkIDPath struct {
	LinkID string `json:"link_id" path:"link_id" jsonschema:"minLength=1,maxLength=64" jsonschema_description:"The link's id, from the list of the account's view links." error:"invalid link id"`
}

type createViewLinkRequest struct {
	models.ViewLinkRequest
}

type adminViewLinkRequest struct {
	userIDPath
	models.ViewLinkRequest
}

type adminViewLinkIDRequest struct {
	userIDPath
	viewLinkIDPath
}

type viewLinkReply struct {
	ViewPath string              `json:"view_path" jsonschema_description:"Path of the view link. Anyone holding it sees the account read-only: treat it like a password. Shown only now."`
	Link     models.ViewLinkInfo `json:"link"`
}

type viewLinksReply struct {
	Links []models.ViewLinkInfo `json:"links" jsonschema_description:"Newest first, revoked and expired ones included for 30 days."`
}

type revokeViewLinkReply struct {
	Link  models.ViewLinkInfo `json:"link"`
	Ended int                 `json:"ended" jsonschema_description:"Views it had open, now ended."`
}

type viewRequest struct {
	Credential string `json:"credential"`
	// Auto is the page opening the link by itself, with no button pressed.
	Auto bool `json:"auto,omitempty"`
}

// ShowViewPage answers a visit to a view link with the ordinary app page,
// which sees the /view/ path and asks the person to confirm, as for a login
// link (ShowLoginPage): a link preview or a mail scanner opening it spends
// nothing, and someone signed in is told that looking will sign them out.
// A link made with auto_open skips the question: the page's script opens it
// (POST /api/view with auto), unless someone is signed in to their own
// account here. The GET itself still spends nothing.
func ( handlers *Handlers ) ShowViewPage( c fiber.Ctx ) ( err error ) {
	c.Set( fiber.HeaderReferrerPolicy , "no-referrer" )
	err = handlers.Static.ServeIndex( c )
	return
}

// redeemViewLink opens the account a view link shows, in this browser, as a
// read-only session. Guarded like POST /api/login (sameOrigin), for the same
// reason: no session exists yet to hold a CSRF token.
//
// @route("POST /api/view", summary="Open a view link",
//     tag="Sign-in", access=PUBLIC, use=[sameOrigin( loginElsewhere )],
//     description="Opens the account a view link shows, read-only, in this browser. Any session the "
//         "browser held ends first. A view never asks for a two-factor code: it can change nothing. "
//         "With auto, a link made without auto_open answers 409 and spends nothing.",
//     errors=(409,),
// )
func ( handlers *Handlers ) redeemViewLink( c fiber.Ctx , in *viewRequest ) ( reply *okReply , err error ) {
	credential := strings.Trim( strings.TrimSpace( in.Credential ) , "/" )
	var signed *models.SignIn
	redeem_err := models.ErrViewLinkInvalid
	if store , bind_err := handlers.Guard.Bind( c , credential ); bind_err == nil {
		signed , redeem_err = models.RedeemViewLink( store , credential , handlers.cfg().SessionTTL , in.Auto )
	}
	if redeem_err != nil {
		if errors.Is( redeem_err , models.ErrViewLinkNeedsConfirm ) {
			err = refuse( fiber.StatusConflict , redeem_err.Error() )
			return
		}
		if errors.Is( redeem_err , models.ErrViewLinkInvalid ) {
			handlers.auditAs( c , logs.Anonymous() , logs.KindAuth , logs.LevelWarn , "view link refused" , nil )
			err = refuse( fiber.StatusBadRequest , "invalid view link" )
			return
		}
		err = redeem_err
		return
	}
	handlers.auditAs( c , handlers.logUser( c , signed.UserID , security.MethodSession ) , logs.KindAuth , logs.LevelInfo , "view link used" , fiber.Map{ "ip": c.IP() } )
	if _ , err = handlers.signIn( c , signed ); err != nil { return }
	reply = &okReply{ Ok: true }
	return
}

// listMyViewLinks is the caller's own view links.
//
// @route("GET /api/account/view-links", summary="Your view links",
//     tag="Account", access=SESSION_ONLY,
// )
func ( handlers *Handlers ) listMyViewLinks( c fiber.Ctx , in *apidoc.None ) ( reply *viewLinksReply , err error ) {
	links , err := models.ListViewLinks( handlers.store( c ) , security.UserFrom( c ).ID )
	if err != nil { return }
	reply = &viewLinksReply{ Links: links }
	return
}

// createMyViewLink makes a view link to the caller's own account.
//
// @route("POST /api/account/view-links", summary="Make a view link to your account",
//     tag="Account", access=SESSION_ONLY,
//     description="A link that shows your account to whoever opens it, read-only, with no sign-in. It "
//         "lasts 7 days and any number of visits unless you say otherwise. The path is shown only now.",
// )
func ( handlers *Handlers ) createMyViewLink( c fiber.Ctx , in *createViewLinkRequest ) ( reply *viewLinkReply , err error ) {
	user_id := security.UserFrom( c ).ID
	reply , err = handlers.issueViewLink( c , user_id , in.ViewLinkRequest )
	return
}

// revokeMyViewLink stops one of the caller's own view links.
//
// @route("POST /api/account/view-links/{link_id}/revoke", summary="Stop one of your view links",
//     tag="Account", access=SESSION_ONLY, errors=(404,),
//     description="The link stops working, and every view it has open ends.",
// )
func ( handlers *Handlers ) revokeMyViewLink( c fiber.Ctx , in *viewLinkIDPath ) ( reply *revokeViewLinkReply , err error ) {
	user_id := security.UserFrom( c ).ID
	reply , err = handlers.revokeViewLink( c , user_id , in.LinkID )
	return
}

// listUserViewLinks is an account's view links, for an admin.
//
// @route("GET /api/admin/users/{user_id}/view-links", summary="An account's view links",
//     tag="Admin", role=ADMIN, errors=(404,),
//     description="The account's view links, newest first, with what each allows and whether it still "
//         "opens the account. Revoked and expired ones stay listed for 30 days.",
//     mcp="admin_list_view_links",
// )
func ( handlers *Handlers ) listUserViewLinks( c fiber.Ctx , in *userIDPath ) ( reply *viewLinksReply , err error ) {
	if _ , get_err := models.GetUser( handlers.store( c ) , in.UserID ); get_err != nil {
		err = refuse( fiber.StatusNotFound , "no such user" )
		return
	}
	links , err := models.ListViewLinks( handlers.store( c ) , in.UserID )
	if err != nil { return }
	reply = &viewLinksReply{ Links: links }
	return
}

// createUserViewLink makes a view link to someone's account, for an admin.
//
// @route("POST /api/admin/users/{user_id}/view-links", summary="Make a view link to an account",
//     tag="Admin", role=ADMIN, errors=(404,409),
//     description="A link that shows the account to whoever opens it, read-only, with no sign-in: what "
//         "the person sees, minus their sign-in settings. It lasts 7 days and any number of visits unless "
//         "you say otherwise. The owner rule applies; an owner seat and a service account have none. The "
//         "path is shown only now.",
//     mcp="admin_create_view_link", call=withViewURL,
// )
func ( handlers *Handlers ) createUserViewLink( c fiber.Ctx , in *adminViewLinkRequest ) ( reply *viewLinkReply , err error ) {
	reply , err = handlers.issueViewLink( c , in.UserID , in.ViewLinkRequest )
	return
}

// revokeUserViewLink stops one of an account's view links, for an admin.
//
// @route("POST /api/admin/users/{user_id}/view-links/{link_id}/revoke", summary="Stop an account's view link",
//     tag="Admin", role=ADMIN, errors=(404,),
//     description="The link stops working, and every view it has open ends. The owner rule applies.",
//     mcp="admin_revoke_view_link", destructive=True,
// )
func ( handlers *Handlers ) revokeUserViewLink( c fiber.Ctx , in *adminViewLinkIDRequest ) ( reply *revokeViewLinkReply , err error ) {
	reply , err = handlers.revokeViewLink( c , in.UserID , in.LinkID )
	return
}

func ( handlers *Handlers ) issueViewLink( c fiber.Ctx , user_id uint64 , request models.ViewLinkRequest ) ( reply *viewLinkReply , err error ) {
	credential , info , issue_err := models.IssueViewLink( handlers.store( c ) , user_id , security.UserFrom( c ).ID , request )
	switch {
	case errors.Is( issue_err , models.ErrBadViewLink ) || errors.Is( issue_err , models.ErrViewLinkAutoOpen ):
		err = refuse( fiber.StatusBadRequest , issue_err.Error() )
		return
	case issue_err != nil:
		err = actOnRefusal( issue_err , "make a view link to" )
		return
	}
	var expires any
	if info.ExpiresAt != nil { expires = info.ExpiresAt.Format( time.RFC3339 ) }
	handlers.audit( c , logs.KindAuth , "view link created" , fiber.Map{ "user_id": user_id , "link_id": info.ID , "label": info.Label , "max_uses": info.MaxUses , "expires_at": expires , "show_banner": info.ShowBanner , "auto_open": info.AutoOpen } )
	reply = &viewLinkReply{ ViewPath: "/view/" + credential , Link: info }
	return
}

func ( handlers *Handlers ) revokeViewLink( c fiber.Ctx , user_id uint64 , link_id string ) ( reply *revokeViewLinkReply , err error ) {
	info , ended , revoke_err := models.RevokeViewLink( handlers.store( c ) , user_id , link_id , security.UserFrom( c ).ID )
	switch {
	case errors.Is( revoke_err , models.ErrViewLinkNotFound ) || errors.Is( revoke_err , db.ErrNotFound ):
		err = refuse( fiber.StatusNotFound , "view link not found" )
		return
	case revoke_err != nil:
		err = actOnRefusal( revoke_err , "revoke a view link of" )
		return
	}
	handlers.audit( c , logs.KindAuth , "view link revoked" , fiber.Map{ "user_id": user_id , "link_id": link_id , "ended": ended } )
	reply = &revokeViewLinkReply{ Link: info , Ended: ended }
	return
}
