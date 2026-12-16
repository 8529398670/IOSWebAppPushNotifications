package routes

import (
	errors "errors"

	fiber "github.com/gofiber/fiber/v3"

	db "ipb/server/db"
	logs "ipb/server/logs"
	models "ipb/server/models"
	security "ipb/server/security"
)

// Mirrors (portal contract capability user_data_mirror, spec AUTH-69..76):
// one account's data kept copied into another, and back when two-way. See
// models/mirror.go.

type mirrorIDPath struct {
	MirrorID uint64 `json:"mirror_id" path:"mirror_id" jsonschema:"minimum=1" jsonschema_description:"The mirror's id, from GET /api/admin/mirrors (admin_list_mirrors over MCP)." error:"invalid mirror id"`
}

type createMirrorRequest struct {
	FromUserID  uint64 `json:"from_user_id" jsonschema:"minimum=1" jsonschema_description:"The account whose data is mirrored." error:"invalid from_user_id"`
	ToUserID    uint64 `json:"to_user_id" jsonschema:"minimum=1" jsonschema_description:"The account that receives the copies." error:"invalid to_user_id"`
	TwoWay      bool   `json:"two_way,omitempty" jsonschema_description:"Mirror to_user_id's data back to from_user_id too. When a record changed on both sides, the later change wins."`
	OnNameClash string `json:"on_name_clash,omitempty" jsonschema:"enum=suffix,enum=merge,enum=skip" jsonschema_description:"A record whose name the other account already has: suffix (the default) copies it with \" (from <name>)\" added; skip leaves it out. merge is suffix here." error:"on_name_clash must be suffix, merge or skip"`
}

type listMirrorsRequest struct {
	UserID uint64 `json:"user_id,omitempty" query:"user_id" jsonschema:"minimum=0" jsonschema_description:"Only the mirrors this account is on, either side." error:"invalid user id"`
}

type deleteMirrorRequest struct {
	mirrorIDPath
	RemoveCopies bool `json:"remove_copies,omitempty" jsonschema_description:"Delete the copies the mirror made too. Without it they stay, as ordinary records of the account they are in."`
}

type mirrorReply struct {
	Mirror *models.Mirror `json:"mirror"`
}

type mirrorsReply struct {
	Mirrors []*models.Mirror `json:"mirrors"`
}

type deleteMirrorReply struct {
	Ok      bool `json:"ok"`
	Removed int  `json:"removed" jsonschema_description:"Copies deleted (remove_copies)."`
}

// createMirror sets up a mirror and runs its first sync.
//
// @route("POST /api/admin/mirrors", summary="Mirror one account's data into another",
//     tag="Admin", role=ADMIN, errors=(400,404,409),
//     description="Copies what from_user_id makes in the app to to_user_id, and keeps the copies current: "
//         "new records, changes and deletes follow within about a minute. two_way mirrors to_user_id's "
//         "back as well; when a record changed on both sides, the later change wins. Records that arrived "
//         "through a mirror are never mirrored onward. The parts are copy-from's (themes and shortcuts are "
//         "not mirrored); the refusals are copy-from's, plus 409 when the two accounts already have a "
//         "mirror. The first sync runs now, and the reply carries its report.",
//     mcp="admin_create_mirror",
// )
func ( handlers *Handlers ) createMirror( c fiber.Ctx , in *createMirrorRequest ) ( reply *mirrorReply , err error ) {
	mirror , create_err := models.CreateMirror( handlers.store( c ) , in.FromUserID , in.ToUserID , in.TwoWay , in.OnNameClash , security.UserFrom( c ).ID )
	if err = mirrorRefusal( create_err , "mirror data to or from" ); err != nil { return }
	handlers.audit( c , logs.KindAdmin , "mirror created" , fiber.Map{ "mirror_id": mirror.ID , "from_user_id": mirror.FromUserID , "to_user_id": mirror.ToUserID , "two_way": mirror.TwoWay , "on_name_clash": mirror.OnNameClash } )
	handlers.Webhooks.EmitAs( handlers.store( c ) , webhookActor( c ) , models.EventMirrorCreated , map[string]any{ "mirror_id": mirror.ID , "from_user_id": mirror.FromUserID , "to_user_id": mirror.ToUserID , "two_way": mirror.TwoWay } )
	reply = &mirrorReply{ Mirror: mirror }
	return
}

// listMirrors is every mirror, or one account's.
//
// @route("GET /api/admin/mirrors", summary="Mirrors between accounts",
//     tag="Admin", role=ADMIN,
//     description="Every mirror, or with user_id only those that account is on, with each one's last sync, "
//         "its report and any error.",
//     mcp="admin_list_mirrors",
// )
func ( handlers *Handlers ) listMirrors( c fiber.Ctx , in *listMirrorsRequest ) ( reply *mirrorsReply , err error ) {
	mirrors , err := models.ListMirrors( handlers.store( c ) , in.UserID )
	if err != nil { return }
	reply = &mirrorsReply{ Mirrors: mirrors }
	return
}

// syncMirror runs one mirror's sync now, rather than waiting for the job.
//
// @route("POST /api/admin/mirrors/{mirror_id}/sync", summary="Bring a mirror up to date now",
//     tag="Admin", role=ADMIN, errors=(404,409),
//     description="Runs the mirror's sync now and answers with it; the sync also runs on its own every 30 "
//         "seconds or so.",
//     mcp="admin_sync_mirror",
// )
func ( handlers *Handlers ) syncMirror( c fiber.Ctx , in *mirrorIDPath ) ( reply *mirrorReply , err error ) {
	mirror , sync_err := models.SyncMirror( handlers.store( c ) , in.MirrorID )
	if err = mirrorRefusal( sync_err , "mirror data to or from" ); err != nil { return }
	reply = &mirrorReply{ Mirror: mirror }
	return
}

// deleteMirror ends a mirror.
//
// @route("POST /api/admin/mirrors/{mirror_id}/delete", summary="End a mirror",
//     tag="Admin", role=ADMIN, errors=(404,),
//     description="The mirror stops. Its copies stay, as ordinary records of the account they are in, "
//         "unless remove_copies is true.",
//     mcp="admin_delete_mirror", destructive=True,
// )
func ( handlers *Handlers ) deleteMirror( c fiber.Ctx , in *deleteMirrorRequest ) ( reply *deleteMirrorReply , err error ) {
	mirror , removed , delete_err := models.DeleteMirror( handlers.store( c ) , in.MirrorID , in.RemoveCopies , security.UserFrom( c ).ID )
	if err = mirrorRefusal( delete_err , "end a mirror of" ); err != nil { return }
	handlers.audit( c , logs.KindAdmin , "mirror deleted" , fiber.Map{ "mirror_id": mirror.ID , "from_user_id": mirror.FromUserID , "to_user_id": mirror.ToUserID , "remove_copies": in.RemoveCopies , "removed": removed } )
	handlers.Webhooks.EmitAs( handlers.store( c ) , webhookActor( c ) , models.EventMirrorDeleted , map[string]any{ "mirror_id": mirror.ID , "from_user_id": mirror.FromUserID , "to_user_id": mirror.ToUserID , "removed": removed } )
	reply = &deleteMirrorReply{ Ok: true , Removed: removed }
	return
}

// mirrorRefusal is the answer to a mirror route's error, or nil for none.
func mirrorRefusal( err error , what string ) ( refused error ) {
	switch {
	case err == nil:
	case errors.Is( err , models.ErrCopySameAccount ) || errors.Is( err , models.ErrCopyClashMode ):
		refused = refuse( fiber.StatusBadRequest , err.Error() )
	case errors.Is( err , models.ErrMirrorNotFound ):
		refused = refuse( fiber.StatusNotFound , "mirror not found" )
	case errors.Is( err , db.ErrNotFound ):
		refused = refuse( fiber.StatusNotFound , "no such user" )
	default:
		refused = actOnRefusal( err , what )
	}
	return
}
