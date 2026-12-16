package routes

import (
	bytes "bytes"
	io "io"
	log "log"
	net "net"
	strconv "strconv"
	time "time"

	fiber "github.com/gofiber/fiber/v3"

	apidoc "ipb/server/apidoc"
	logs "ipb/server/logs"
	models "ipb/server/models"
	security "ipb/server/security"
)

// Moving an account to another instance (portal contract capability
// account_transfer, spec AUTH-79..88): ProjectPortal's "Move to another
// instance" exports a bundle from one instance and sends it, unchanged, to
// the import of another. Neither route deletes anything: the portal deletes
// the source account through the delete route once the import answered.
// See models/transfer.go.

// transferWait is how long one read or write of a bundle may stall before
// the connection is given up: a bundle takes as long as it takes, so the
// server's whole-request timeouts are moved along piece by piece instead.
const transferWait = 60 * time.Second

type importUserDataRequest struct {
	userIDPath
	OnNameClash string `json:"on_name_clash,omitempty" query:"on_name_clash" jsonschema_description:"A record whose name the account already has: suffix (the default) imports it with \" (from <exported account's name>)\" added; merge puts its items into the account's record of that name where the part supports it, and is suffix elsewhere; skip leaves it out."`
	DryRun      string `json:"dry_run,omitempty" query:"dry_run" jsonschema_description:"true reads the whole bundle and says what would be imported, and writes nothing; false (the default) imports it."`
}

type importUserDataReply struct {
	DryRun         bool                   `json:"dry_run"`
	Parts          []models.ImportedPart  `json:"parts" jsonschema_description:"What each part imported, in the order the app registered them."`
	NotTransferred []models.NotCopiedPart `json:"not_transferred" jsonschema_description:"The kinds of record that did not move, and why: shared between people, or not transferable yet."`
}

// transferStream is a bundle on its way out: each read moves the
// connection's write deadline along, and closing it (the client went away)
// ends the export.
type transferStream struct {
	source     *io.PipeReader
	connection net.Conn
}

func ( stream *transferStream ) Read( into []byte ) ( count int , err error ) {
	if stream.connection != nil { stream.connection.SetWriteDeadline( time.Now().Add( transferWait ) ) }
	count , err = stream.source.Read( into )
	return
}

func ( stream *transferStream ) Close() ( err error ) {
	err = stream.source.Close()
	return
}

// transferBody is a bundle on its way in: each read moves the connection's
// read deadline along.
type transferBody struct {
	source     io.Reader
	connection net.Conn
}

func ( body *transferBody ) Read( into []byte ) ( count int , err error ) {
	if body.connection != nil { body.connection.SetReadDeadline( time.Now().Add( transferWait ) ) }
	count , err = body.source.Read( into )
	return
}

// exportStart is how the export says it has begun, or why it never did.
type exportStart struct {
	manifest *models.TransferManifest
	err      error
}

// exportUserData streams one account's data as a bundle.
//
// @route("POST /api/admin/users/{user_id}/export", summary="Export an account's data to move it",
//     tag="Admin", role=ADMIN, errors=(404,409), reply_type="application/x-transfer+gzip",
//     reply_description="The bundle: a gzip'd tar of manifest.json, files/<file id> and parts/<part>.jsonl",
//     description="Everything the account made in the app (its themes and shortcuts, its files, and the "
//         "app's own records), as one bundle for POST /api/admin/users/{user_id}/import on another instance "
//         "of this app. Read from one snapshot and streamed as it is made. Sessions, API keys, login, "
//         "invite and view links, webhooks, mirrors, the password, the PIN and two-factor never leave. "
//         "Nothing changes here: moving is export, import, then deleting this account. The bundle holds "
//         "the account's data in the clear, so whoever relays it keeps it no longer than the import takes. "
//         "409 for the owner, an owner seat or a service account; the owner rule applies.",
//     mcp_http="a transfer bundle is a binary stream",
// )
func ( handlers *Handlers ) exportUserData( c fiber.Ctx , in *userIDPath ) ( err error ) {
	store := handlers.store( c )
	actor_id := security.UserFrom( c ).ID
	hook_actor := webhookActor( c )
	reader , writer := io.Pipe()
	first := make( chan exportStart , 1 )
	go func() {
		var manifest *models.TransferManifest
		export_err := models.ExportUserData( store , in.UserID , actor_id , writer , func( started *models.TransferManifest ) {
			manifest = started
			first <- exportStart{ manifest: started }
		} )
		if manifest == nil {
			writer.CloseWithError( export_err )
			first <- exportStart{ err: export_err }
			return
		}
		if export_err != nil { log.Printf( "[transfer] the export of account %d was cut short: %v" , in.UserID , export_err ) }
		// The event waits for the whole bundle, and for the snapshot to
		// close: queuing it writes to the database, which may have to wait
		// for every reader to finish.
		if export_err == nil { handlers.Webhooks.EmitAs( store , hook_actor , models.EventUserExported , map[string]any{ "user_id": in.UserID , "parts": exportCounts( manifest ) } ) }
		writer.CloseWithError( export_err )
	}()
	start := <-first
	if start.err != nil {
		reader.Close()
		err = actOnRefusal( start.err , "export" )
		return
	}
	c.Set( fiber.HeaderContentType , models.TransferMediaType )
	c.Set( fiber.HeaderContentDisposition , `attachment; filename="account-` + strconv.FormatUint( in.UserID , 10 ) + `.transfer.tar.gz"` )
	c.Set( fiber.HeaderCacheControl , "private, no-store" )
	// A failure after this point closes the connection before the end of
	// the bundle, so it can never pass for a whole one.
	c.Response().SetBodyStream( &transferStream{ source: reader , connection: c.RequestCtx().Conn() } , -1 )
	handlers.audit( c , logs.KindAdmin , "user data exported" , fiber.Map{ "user_id": in.UserID , "parts": exportCounts( start.manifest ) } )
	return
}

// exportCounts is the manifest's parts, as the audit entry and the event
// carry them.
func exportCounts( manifest *models.TransferManifest ) ( counts []map[ string ]any ) {
	counts = []map[ string ]any{}
	for _ , part := range manifest.Parts {
		counts = append( counts , map[ string ]any{ "name": part.Name , "records": part.Records } )
	}
	return
}

// importUserData reads a bundle from another instance into an account here.
//
// @route("POST /api/admin/users/{user_id}/import", summary="Import an account's data from another instance",
//     tag="Admin", role=ADMIN, errors=(400,404,409,413), body_type="application/x-transfer+gzip",
//     description="The body is a bundle from POST /api/admin/users/{user_id}/export on another instance of "
//         "this app, sent as it came; it is exempt from server.body_limit_bytes and capped at "
//         "transfer.max_bytes, as sent and as unpacked (413 too_large). Every record arrives as a new one of "
//         "user_id's, with a new id, in one step: all of it or none. Themes and shortcuts arrive only in an "
//         "account with none of its own. 400 bad_bundle for a bundle that is not well formed; 409 "
//         "format_unsupported, app_mismatch or unknown_part for one this app cannot read; 413 "
//         "instance_quota when the files would pass the instance's storage. 409 for the owner, an owner "
//         "seat or a service account; the owner rule applies. dry_run=true reads it all and writes nothing.",
//     mcp_http="a transfer bundle is a binary stream",
// )
func ( handlers *Handlers ) importUserData( c fiber.Ctx , in *importUserDataRequest ) ( reply *importUserDataReply , err error ) {
	store := handlers.store( c )
	actor_id := security.UserFrom( c ).ID
	if check_err := models.CheckTransferAccount( store , in.UserID , actor_id ); check_err != nil {
		err = actOnRefusal( check_err , "import into" )
		return
	}
	if models.ValidClashMode( in.OnNameClash ) == false {
		err = refuse( fiber.StatusBadRequest , models.ErrCopyClashMode.Error() , fiber.Map{ "field": "on_name_clash" } )
		return
	}
	if in.DryRun != "" && in.DryRun != "true" && in.DryRun != "false" {
		err = refuse( fiber.StatusBadRequest , "dry_run must be true or false" , fiber.Map{ "field": "dry_run" } )
		return
	}
	options := models.TransferImportOptions{ OnNameClash: in.OnNameClash , DryRun: in.DryRun == "true" , MaxBytes: handlers.cfg().Transfer.MaxBytes , Room: -1 }
	if options.OnNameClash == "" { options.OnNameClash = models.ClashSuffix }
	if options.MaxBytes <= 0 { options.MaxBytes = models.DefaultTransferMaxBytes }
	if limits , _ := handlers.instanceRules( c ); limits.StorageBytes > 0 {
		used , used_err := models.StorageUsed( store , 0 )
		if used_err != nil {
			err = used_err
			return
		}
		options.Room = max( limits.StorageBytes - used , 0 )
	}
	if length := c.Request().Header.ContentLength(); length > 0 && int64( length ) > options.MaxBytes {
		err = refuse( fiber.StatusRequestEntityTooLarge , models.ErrTransferTooLarge.Message ).coded( apidoc.CodeTooLarge )
		return
	}
	var body io.Reader = c.Request().BodyStream()
	if body == nil { body = bytes.NewReader( c.Body() ) }
	report , import_err := models.ImportUserData( store , in.UserID , actor_id , &transferBody{ source: body , connection: c.RequestCtx().Conn() } , options )
	if import_err != nil {
		err = actOnRefusal( import_err , "import into" )
		return
	}
	reply = &importUserDataReply{ DryRun: report.DryRun , Parts: report.Parts , NotTransferred: report.NotTransferred }
	if report.DryRun { return }
	counts := []map[ string ]any{}
	for _ , part := range report.Parts {
		counts = append( counts , map[ string ]any{ "name": part.Name , "imported": part.Imported , "merged": part.Merged , "skipped": part.Skipped } )
	}
	handlers.audit( c , logs.KindAdmin , "user data imported" , fiber.Map{ "user_id": in.UserID , "from_display_name": report.FromName , "on_name_clash": options.OnNameClash , "parts": counts } )
	handlers.Webhooks.EmitAs( store , webhookActor( c ) , models.EventUserImported , map[string]any{ "user_id": in.UserID , "from_display_name": report.FromName , "parts": counts } )
	return
}
