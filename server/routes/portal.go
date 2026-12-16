package routes

import (
	errors "errors"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	db "ipb/server/db"
	logs "ipb/server/logs"
	models "ipb/server/models"
	security "ipb/server/security"
)

// RequirePortal makes every portal route answer 404 while auth.portal is off,
// exactly what an unregistered route would say. Per request, because the
// switch can change while the server runs. The portal's keys are refused in
// security.go, so this only closes the routes.
func ( handlers *Handlers ) RequirePortal( c fiber.Ctx ) ( err error ) {
	if handlers.cfg().PortalOn() == false {
		err = notFound( c , "not found" )
		return
	}
	err = c.Next()
	return
}

// The owner's ProjectPortal card (portal contract v3): connect the portal
// through a service account of its own, see its keys, and disconnect it.
// The rules are in models/portal.go. Keys are never managed over MCP.

type portalAccountRow struct {
	ID          uint64      `json:"id"`
	DisplayName string      `json:"display_name"`
	Keys        []apiKeyRow `json:"keys" jsonschema_description:"Its live keys, newest first."`
	SignsInOwner bool       `json:"signs_in_owner" jsonschema_description:"Whether it may sign you, the owner, in (owner_sign_in)."`
}

func ( portalAccountRow ) APIName() ( name string ) { name = "PortalAccount"; return }

type portalReply struct {
	Accounts []portalAccountRow `json:"accounts" jsonschema_description:"Every service account, oldest first."`
}

// getPortal is the card's status: the service accounts and their live keys.
//
// @route("GET /api/owner/portal", summary="ProjectPortal's accounts",
//     tag="Owner", role=OWNER, feature="api_keys", use=[handlers.RequirePortal],
//     description="The service accounts ProjectPortal works through, each with its live keys and when they expire.",
// )
func ( handlers *Handlers ) getPortal( c fiber.Ctx , in *apidoc.None ) ( reply *portalReply , err error ) {
	accounts , err := models.PortalAccounts( handlers.store( c ) )
	if err != nil { return }
	reply = &portalReply{ Accounts: []portalAccountRow{} }
	for _ , account := range accounts {
		row := portalAccountRow{ ID: account.User.ID , DisplayName: account.User.DisplayName , Keys: []apiKeyRow{} , SignsInOwner: account.User.SignsInOwner }
		for _ , key := range account.Keys {
			row.Keys = append( row.Keys , newAPIKeyRow( key , account.User.DisplayName ) )
		}
		reply.Accounts = append( reply.Accounts , row )
	}
	return
}

type portalConnectRequest struct {
	Name string `json:"name,omitempty" jsonschema:"minLength=1,maxLength=80,default=ProjectPortal" jsonschema_description:"The service account's name. Left out: ProjectPortal." error:"name must be 1-80 characters"`
	Days int    `json:"days" jsonschema:"minimum=1,maximum=365" jsonschema_description:"How long the key lasts, in days." error:"days must be 1-365"`
	OwnerSignIn *bool `json:"owner_sign_in,omitempty" jsonschema_description:"true lets the account sign you, the owner, in (owner_sign_in); false stops it. Left out: unchanged."`
}

// connectPortal makes the service account if there is none by that name, and
// one more admin key for it that may make keys and never sign-in links.
//
// @route("POST /api/owner/portal/connect", summary="Connect ProjectPortal",
//     tag="Owner", role=OWNER, feature="api_keys", use=[handlers.RequirePortal], status=201, errors=(403, 409),
//     description="Makes the service account named name (ProjectPortal when left out) if there is none, and "
//         "one admin key for it, lasting days (1-365), that may make keys for other accounts and never makes "
//         "sign-in links for other admins. owner_sign_in true also lets it sign you, the owner, in. Answers with the key and its credential, shown only now: paste it into "
//         "ProjectPortal as this app's admin key.",
// )
func ( handlers *Handlers ) connectPortal( c fiber.Ctx , in *portalConnectRequest ) ( reply *newAPIKeyReply , err error ) {
	name := in.Name
	if name == "" { name = models.DefaultPortalName }
	ttl := time.Duration( in.Days ) * 24 * time.Hour
	// A key in control lists and creates instances (spec INST-33), so making
	// one waits for the owner's two-factor, as a second instance does (INST-23).
	if security.InControl( c ) && handlers.cfg().Instances.OwnerTwoFactorRequired && security.UserFrom( c ).TwoFactorOn() == false {
		err = refuse( fiber.StatusForbidden , "turn two-factor sign-in on for your account before connecting ProjectPortal to the whole server" + handlers.twoFactorOffHint() ).coded( apidoc.CodeTwoFactorNeeded )
		return
	}
	if err = handlers.accountRoom( c ); err != nil { return }
	credential , key , user , connect_err := models.ConnectPortal( handlers.store( c ) , security.UserFrom( c ).ID , name , ttl )
	switch {
	case errors.Is( connect_err , models.ErrBadPortalName ):
		err = refuse( fiber.StatusBadRequest , connect_err.Error() )
		return
	case errors.Is( connect_err , models.ErrAPIKeyLimit ):
		err = refuse( fiber.StatusBadRequest , "that account already has the maximum number of live API keys" )
		return
	case errors.Is( connect_err , models.ErrOwnerRequired ):
		err = refuse( fiber.StatusForbidden , "only the owner connects ProjectPortal" ).coded( apidoc.CodeOwnerRequired )
		return
	case connect_err != nil:
		err = connect_err
		return
	}
	if in.OwnerSignIn != nil {
		if err = models.SetPortalSignsInOwner( handlers.store( c ) , security.UserFrom( c ).ID , user.ID , *in.OwnerSignIn ); err != nil { return }
		handlers.audit( c , logs.KindAdmin , "portal owner sign-in set" , fiber.Map{ "user_id": user.ID , "on": *in.OwnerSignIn } )
	}
	reply = &newAPIKeyReply{ apiKeyRow: newAPIKeyRow( key , user.DisplayName ) , Credential: credential }
	handlers.audit( c , logs.KindAdmin , "portal connected" , fiber.Map{ "user_id": user.ID , "key_id": key.ID , "expires_at": key.ExpiresAt } )
	handlers.Webhooks.EmitAs( handlers.store( c ) , webhookActor( c ) , models.EventAPIKeyCreated , map[string]any{ "key_id": key.ID , "user_id": key.UserID , "name": key.Name , "role": key.Role , "created_by": security.UserFrom( c ).ID } )
	return
}

type portalDisconnectRequest struct {
	UserID uint64 `json:"user_id" jsonschema_description:"The service account."`
}

type portalDisconnectReply struct {
	Ok      bool `json:"ok"`
	Revoked int  `json:"revoked" jsonschema_description:"Its keys revoked. The keys and links they made went with them."`
}

// disconnectPortal revokes every key of a service account.
//
// @route("POST /api/owner/portal/disconnect", summary="Disconnect ProjectPortal",
//     tag="Owner", role=OWNER, feature="api_keys", use=[handlers.RequirePortal], errors=(404,),
//     description="Revokes every key of the service account user_id, and with them every key and link those "
//         "keys made. The account stays, with no way in, until Connect gives it a key again.",
// )
func ( handlers *Handlers ) disconnectPortal( c fiber.Ctx , in *portalDisconnectRequest ) ( reply *portalDisconnectReply , err error ) {
	revoked , disconnect_err := models.DisconnectPortal( handlers.store( c ) , security.UserFrom( c ).ID , in.UserID )
	switch {
	case errors.Is( disconnect_err , db.ErrNotFound ) || errors.Is( disconnect_err , models.ErrNotService ):
		err = refuse( fiber.StatusNotFound , "no such service account" )
		return
	case disconnect_err != nil:
		err = actOnRefusal( disconnect_err , "disconnect" )
		return
	}
	handlers.audit( c , logs.KindAdmin , "portal disconnected" , fiber.Map{ "user_id": in.UserID , "revoked": revoked } )
	reply = &portalDisconnectReply{ Ok: true , Revoked: revoked }
	return
}

type portalOwnerSignInRequest struct {
	UserID uint64 `json:"user_id" jsonschema:"minimum=1" jsonschema_description:"The service account." error:"invalid user id"`
	On     bool   `json:"on" jsonschema_description:"true lets it make one-time login links for you; false stops it."`
}

// setPortalOwnerSignIn is the owner's switch for owner_sign_in: whether
// ProjectPortal's account may sign the owner in here.
//
// @route("POST /api/owner/portal/owner-sign-in", summary="Let ProjectPortal sign you in",
//     tag="Owner", role=OWNER, feature="api_keys", use=[handlers.RequirePortal], errors=(404,),
//     description="on true lets the service account user_id make one-time, 15-minute login links for you, "
//         "the owner, so Join and Open in ProjectPortal sign you in as yourself. on false stops it. Links it "
//         "already made still work until used or expired; Disconnect voids them.",
// )
func ( handlers *Handlers ) setPortalOwnerSignIn( c fiber.Ctx , in *portalOwnerSignInRequest ) ( reply *okReply , err error ) {
	set_err := models.SetPortalSignsInOwner( handlers.store( c ) , security.UserFrom( c ).ID , in.UserID , in.On )
	switch {
	case errors.Is( set_err , db.ErrNotFound ) || errors.Is( set_err , models.ErrNotService ):
		err = refuse( fiber.StatusNotFound , "no such service account" )
		return
	case errors.Is( set_err , models.ErrOwnerRequired ):
		err = refuse( fiber.StatusForbidden , "only the owner does this" ).coded( apidoc.CodeOwnerRequired )
		return
	case set_err != nil:
		err = set_err
		return
	}
	handlers.audit( c , logs.KindAdmin , "portal owner sign-in set" , fiber.Map{ "user_id": in.UserID , "on": in.On } )
	reply = &okReply{ Ok: true }
	return
}

type ownerLoginLinkReply struct {
	loginLinkReply
	UserID uint64 `json:"user_id" jsonschema_description:"The owner's account id here."`
}

// portalOwnerLoginLink is owner_sign_in: ProjectPortal's service account
// asking for a login link for the owner, which the owner allowed. Its key
// made it, so revoking the key voids it.
//
// @route("POST /api/portal/owner-login-link", summary="A login link for the owner, for ProjectPortal",
//     tag="Owner", access=KEY_ONLY, role=ADMIN, feature="api_keys", use=[handlers.RequirePortal],
//     description="Only a service account's key, and only once the owner switched on \"Sign me in from "
//         "ProjectPortal\" for that account (403 otherwise). Answers a login link for the owner that works "
//         "once, for 15 minutes, and user_id, the owner's id here. Two-factor sign-in still asks for a code.",
//     mcp_http="ProjectPortal's own call: a way in as the owner is never an agent's tool.",
// )
func ( handlers *Handlers ) portalOwnerLoginLink( c fiber.Ctx , in *apidoc.None ) ( reply *ownerLoginLinkReply , err error ) {
	actor := security.ActorFrom( c )
	if actor.User.IsService() == false {
		err = refuse( fiber.StatusForbidden , "only ProjectPortal's service account may ask for this" ).coded( apidoc.CodeForbidden )
		return
	}
	credential , info , owner_id , issue_err := models.IssuePortalOwnerLink( handlers.store( c ) , actor.User.ID , actor.LineageKey() )
	switch {
	case errors.Is( issue_err , models.ErrOwnerSignInOff ):
		err = refuse( fiber.StatusForbidden , issue_err.Error() )
		return
	case issue_err != nil:
		err = issue_err
		return
	}
	handlers.audit( c , logs.KindAuth , "owner login link made for the portal" , fiber.Map{ "service_id": actor.User.ID , "expires_at": info.ExpiresAt } )
	reply = &ownerLoginLinkReply{ loginLinkReply: newLoginLinkReply( credential , info ) , UserID: owner_id }
	return
}

// twoFactorOffHint finishes a two_factor_needed refusal when the server has
// two-factor switched off, since the owner cannot turn it on until it is.
func ( handlers *Handlers ) twoFactorOffHint() string {
	if handlers.cfg().TwoFactorEnabled { return "" }
	return "; two-factor sign-in is off on this server, so switch two_factor on in Settings first"
}
