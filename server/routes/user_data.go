package routes

import (
	errors "errors"

	fiber "github.com/gofiber/fiber/v3"

	db "ipb/server/db"
	logs "ipb/server/logs"
	models "ipb/server/models"
	security "ipb/server/security"
)

type copyUserDataRequest struct {
	userIDPath
	FromUserID  uint64 `json:"from_user_id" jsonschema:"minimum=1" jsonschema_description:"The account whose data is copied. user_id, in the path, receives the copy." error:"invalid from_user_id"`
	OnNameClash string `json:"on_name_clash,omitempty" jsonschema:"enum=suffix,enum=merge,enum=skip" jsonschema_description:"A record whose name the target already has: suffix (the default) copies it with \" (from <source's name>)\" added; merge puts its items into the target's record of that name where the part supports it, and is suffix elsewhere; skip leaves it out." error:"on_name_clash must be suffix, merge or skip"`
	DryRun      bool   `json:"dry_run,omitempty" jsonschema_description:"Say what would be copied, and write nothing."`
}

type copyUserDataReply struct {
	DryRun    bool                   `json:"dry_run"`
	Parts     []models.PartReport    `json:"parts" jsonschema_description:"What each part copied, in the order the app registered them."`
	NotCopied []models.NotCopiedPart `json:"not_copied" jsonschema_description:"The kinds of record this app never copies, and why: records shared between people."`
}

// copyUserData copies one account's data to another in this database
// (portal contract capability user_data_copy): what ProjectPortal's
// "Duplicate a person" and "Import data from someone" call after making the
// account. What is copied is the parts the app registered (models/user_data.go).
//
// @route("POST /api/admin/users/{user_id}/copy-from", summary="Copy another account's data into this one",
//     tag="Admin", role=ADMIN, errors=(400,404,409),
//     description="Copies what from_user_id made in the app (its themes and shortcuts, its files, and the "
//         "app's own records) to user_id, as new records, in one step: all of it or none. Sessions, API keys, "
//         "login and invite links, webhooks, the password, the PIN and two-factor are never copied. Themes "
//         "and shortcuts are copied only to an account with none of its own. 409 when either account is the "
//         "owner, an owner seat or a service account; the owner rule applies to both accounts. dry_run says "
//         "what would be copied and writes nothing.",
//     mcp="admin_copy_user_data",
// )
func ( handlers *Handlers ) copyUserData( c fiber.Ctx , in *copyUserDataRequest ) ( reply *copyUserDataReply , err error ) {
	options := models.CopyOptions{ OnNameClash: in.OnNameClash , DryRun: in.DryRun }
	if options.OnNameClash == "" { options.OnNameClash = models.ClashSuffix }
	report , copy_err := models.CopyUserData( handlers.store( c ) , in.UserID , in.FromUserID , security.UserFrom( c ).ID , options )
	switch {
	case errors.Is( copy_err , models.ErrCopySameAccount ) || errors.Is( copy_err , models.ErrCopyClashMode ):
		err = refuse( fiber.StatusBadRequest , copy_err.Error() )
		return
	case errors.Is( copy_err , db.ErrNotFound ):
		err = refuse( fiber.StatusNotFound , "no such user" )
		return
	case copy_err != nil:
		err = actOnRefusal( copy_err , "copy data to or from" )
		return
	}
	reply = &copyUserDataReply{ DryRun: report.DryRun , Parts: report.Parts , NotCopied: report.NotCopied }
	if report.DryRun { return }
	counts := []map[ string ]any{}
	for _ , part := range report.Parts {
		counts = append( counts , map[ string ]any{ "name": part.Name , "copied": part.Copied , "merged": part.Merged , "skipped": part.Skipped } )
	}
	handlers.audit( c , logs.KindAdmin , "user data copied" , fiber.Map{ "user_id": in.UserID , "from_user_id": in.FromUserID , "on_name_clash": options.OnNameClash , "parts": counts } )
	handlers.Webhooks.EmitAs( handlers.store( c ) , webhookActor( c ) , models.EventUserDataCopied , map[string]any{ "from_user_id": in.FromUserID , "to_user_id": in.UserID , "parts": counts } )
	return
}
