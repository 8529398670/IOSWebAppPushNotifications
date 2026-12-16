package routes

import (
	errors "errors"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	db "ipb/server/db"
	instances "ipb/server/instances"
	logs "ipb/server/logs"
	models "ipb/server/models"
)

// Moving one account to another instance of this container (portal contract
// capability account_move, spec INST-42..46): the transfer's export piped
// into its import inside the process (models/move.go). ProjectPortal uses it
// when both instances are in one container; the export and import routes
// (transfer.go) are for two containers.

type moveAccountRequest struct {
	instancePath
	UserID      uint64 `json:"user_id" path:"user_id" jsonschema:"minimum=1" jsonschema_description:"The account to move, in instance iid." error:"invalid user id"`
	ToIID       string `json:"to_iid" jsonschema_description:"The instance it moves to, another of this container's."`
	IntoUserID  uint64 `json:"into_user_id,omitempty" jsonschema_description:"An account of to_iid to merge into. Left out, the move creates one with the source's display name, role, expiry and username."`
	OnNameClash string `json:"on_name_clash,omitempty" jsonschema_description:"A record whose name the receiving account already has: suffix (the default), merge or skip, as the import's."`
	DryRun      bool   `json:"dry_run,omitempty" jsonschema_description:"true runs the whole move and keeps nothing: nothing is created, imported or deleted."`
	KeepSource  bool   `json:"keep_source,omitempty" jsonschema_description:"true leaves the source account where it is; by default it is deleted once the move has committed."`
}

type moveAccountReply struct {
	DryRun         bool                   `json:"dry_run"`
	UserID         uint64                 `json:"user_id" jsonschema_description:"The receiving account in to_iid; 0 on a dry run that would have created one."`
	Created        bool                   `json:"created" jsonschema_description:"true when the move made the receiving account (or would have, on a dry run)."`
	SourceDeleted  bool                   `json:"source_deleted" jsonschema_description:"false with keep_source, on a dry run, or when the delete after the move failed: then the account is in both instances until it is deleted."`
	Parts          []models.ImportedPart  `json:"parts" jsonschema_description:"What each part imported, in the order the app registered them."`
	NotTransferred []models.NotCopiedPart `json:"not_transferred" jsonschema_description:"The kinds of record that did not move, and why."`
}

// instanceStateRefusal is INST-44's refusal for an instance a move cannot
// use: 503 while it is restored, 410 once deleted for good, 409 archived.
func instanceStateRefusal( instance instances.Instance ) ( err error ) {
	switch instance.Status {
	case instances.StatusOffline:
		err = refuse( fiber.StatusServiceUnavailable , "this instance is being restored" ).coded( apidoc.CodeInstanceOffline )
	case instances.StatusPurged:
		err = refuse( fiber.StatusGone , "this instance was deleted for good" ).coded( apidoc.CodeInstancePurged )
	case instances.StatusArchived:
		err = refuse( fiber.StatusConflict , "this instance is archived" ).coded( apidoc.CodeConflict )
	}
	return
}

// moveAccount moves one account of instance iid, with what it made, into
// instance to_iid (INST-42). Refusals come in INST-44's order, before
// anything is written.
//
// @route("POST /api/owner/instances/{iid}/users/{user_id}/move", summary="Move an account to another instance",
//     tag="Instances", role=ADMIN, use=[handlers.Guard.RequireControl, handlers.Guard.RequireOwnerOrControlKey], errors=(400,403,404,409,410,413,503),
//     description="Moves one account of instance iid, with everything it made, into instance to_iid of this "
//         "container, in one step: the export and import of an account's data, inside the server, with no size "
//         "cap. Records get new ids, names clash by on_name_clash, files are sealed again under the target's keys. "
//         "Without into_user_id the move creates the receiving account; unless keep_source, the source account "
//         "is deleted once the move has committed. 404 for an instance or account that is not there; 400 when "
//         "to_iid is iid; 503 instance_offline, 410 instance_purged or 409 for an archived instance; 409 "
//         "owner_seat for an owner seat, 409 for a service account, 409 instance_full past the target's "
//         "max_accounts, 409 for a username the target already has; 413 instance_quota past its storage. "
//         "For the owner's session in control, or a service account's admin key in control (ProjectPortal's).",
//     mcp_http="For ProjectPortal's control key, which calls the HTTP API; an MCP connection works inside one instance.",
// )
func ( handlers *Handlers ) moveAccount( c fiber.Ctx , in *moveAccountRequest ) ( reply *moveAccountReply , err error ) {
	from_instance , from_known := handlers.Instances.Get( in.IID )
	to_instance , to_known := handlers.Instances.Get( in.ToIID )
	if from_known == false || to_known == false {
		err = refuse( fiber.StatusNotFound , "no such instance" ).coded( apidoc.CodeNotFound )
		return
	}
	// The accounts are looked up in each instance that can be opened; one
	// that cannot is refused for its state below.
	from , release_from , from_err := handlers.Instances.Acquire( in.IID )
	defer release_from()
	to , release_to , to_err := handlers.Instances.Acquire( in.ToIID )
	defer release_to()
	if from_err == nil {
		if _ , get_err := models.GetUser( from , in.UserID ); get_err != nil {
			err = actOnRefusal( get_err , "move" )
			return
		}
	}
	if to_err == nil && in.IntoUserID != 0 {
		if _ , get_err := models.GetUser( to , in.IntoUserID ); get_err != nil {
			err = refuse( fiber.StatusNotFound , "no such user in the target instance" , fiber.Map{ "field": "into_user_id" } )
			if errors.Is( get_err , db.ErrNotFound ) == false { err = get_err }
			return
		}
	}
	if in.ToIID == in.IID {
		err = refuse( fiber.StatusBadRequest , "to_iid is the instance the account is already in" , fiber.Map{ "field": "to_iid" } )
		return
	}
	if models.ValidClashMode( in.OnNameClash ) == false {
		err = refuse( fiber.StatusBadRequest , models.ErrCopyClashMode.Error() , fiber.Map{ "field": "on_name_clash" } )
		return
	}
	for _ , instance := range []instances.Instance{ from_instance , to_instance } {
		if err = instanceStateRefusal( instance ); err != nil { return }
	}
	for _ , acquire_err := range []error{ from_err , to_err } {
		if acquire_err != nil {
			err = instanceRefusal( acquire_err )
			return
		}
	}
	limits := to_instance.Effective( handlers.cfg().Instances )
	options := models.MoveOptions{ IntoUserID: in.IntoUserID , OnNameClash: in.OnNameClash , DryRun: in.DryRun , Room: -1 , MaxAccounts: limits.MaxAccounts }
	if options.OnNameClash == "" { options.OnNameClash = models.ClashSuffix }
	if check_err := models.CheckMove( from , in.UserID , to , options ); check_err != nil {
		err = actOnRefusal( check_err , "move" )
		return
	}
	if limits.StorageBytes > 0 {
		used , used_err := models.StorageUsed( to , 0 )
		if used_err != nil {
			err = used_err
			return
		}
		options.Room = max( limits.StorageBytes - used , 0 )
	}
	report , move_err := models.MoveUserData( from , in.UserID , to , options )
	if move_err != nil {
		err = actOnRefusal( move_err , "move" )
		return
	}
	reply = &moveAccountReply{ DryRun: report.DryRun , UserID: report.UserID , Created: report.Created , Parts: report.Parts , NotTransferred: report.NotTransferred }
	if report.DryRun { return }

	hook_actor := webhookActor( c )
	exported := exportCounts( report.Exported )
	handlers.auditIn( c , in.IID , logs.KindAdmin , "user data exported" , fiber.Map{ "user_id": in.UserID , "parts": exported } )
	handlers.Webhooks.EmitAs( from , hook_actor , models.EventUserExported , map[string]any{ "user_id": in.UserID , "parts": exported } )
	imported := []map[ string ]any{}
	for _ , part := range report.Parts {
		imported = append( imported , map[ string ]any{ "name": part.Name , "imported": part.Imported , "merged": part.Merged , "skipped": part.Skipped } )
	}
	handlers.auditIn( c , in.ToIID , logs.KindAdmin , "user data imported" , fiber.Map{ "user_id": report.UserID , "from_display_name": report.FromName , "on_name_clash": options.OnNameClash , "parts": imported } )
	handlers.Webhooks.EmitAs( to , hook_actor , models.EventUserImported , map[string]any{ "user_id": report.UserID , "from_display_name": report.FromName , "parts": imported } )

	// The source goes after the commit, in a transaction of its own
	// (INST-45). If that fails the move still stands, and says so.
	if in.KeepSource == false {
		if _ , delete_err := models.DeleteMovedUser( from , in.UserID , 0 ); delete_err != nil {
			handlers.auditIn( c , in.IID , logs.KindAdmin , "moved account not deleted" , fiber.Map{ "user_id": in.UserID , "error": delete_err.Error() } )
		} else {
			reply.SourceDeleted = true
			handlers.auditIn( c , in.IID , logs.KindAdmin , "user deleted" , deletedDetail( in.UserID , true ) )
			handlers.Webhooks.EmitAs( from , hook_actor , models.EventUserDeleted , deletedDetail( in.UserID , true ) )
		}
	}
	handlers.audit( c , logs.KindAdmin , "account moved" , fiber.Map{
		"from_iid": in.IID , "to_iid": in.ToIID , "from_user_id": in.UserID , "to_user_id": report.UserID ,
		"created": report.Created , "source_deleted": reply.SourceDeleted , "on_name_clash": options.OnNameClash ,
	} )
	return
}
