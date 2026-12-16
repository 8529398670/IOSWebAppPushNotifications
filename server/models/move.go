package models

import (
	errors "errors"
	io "io"
	log "log"
	math "math"

	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// Moving one account to another instance of this container (portal contract
// capability account_move, spec INST-42..46): ExportUserData piped straight
// into ImportUserData inside the process. The bundle is the one
// transfer.go writes and reads, so every rule of the transfer holds, but it
// is never written to disk or sent anywhere, and transfer.max_bytes does
// not apply.

// MoveOptions is how a move runs.
type MoveOptions struct {
	// IntoUserID is the target account to merge into; 0 creates one in the
	// import's transaction (INST-43).
	IntoUserID  uint64
	OnNameClash string
	DryRun      bool
	// Room is how many more file bytes the target instance may hold;
	// negative is no limit. MaxAccounts is its max_accounts, 0 no limit.
	Room        int64
	MaxAccounts int
}

// MoveReport is what a move did: the import's report, and the manifest the
// export wrote (what left the source).
type MoveReport struct {
	ImportReport
	Exported *TransferManifest
}

// errMoveStopped is what the export meets once the import has stopped
// reading: it ends the export and its read transaction.
var errMoveStopped = errors.New( "the import stopped reading" )

// CheckMove runs INST-44's refusals about the two accounts, those after the
// instances' own: db.ErrNotFound for an account that is not there, 409
// owner_seat for an owner seat on either side, 409 conflict for a service
// account on either side, and for an account the move would create, 409
// instance_full past max_accounts and 409 conflict for a username the
// target already has.
func CheckMove( from *db.Store , user_id uint64 , to *db.Store , options MoveOptions ) ( err error ) {
	source , err := GetUser( from , user_id )
	if err != nil { return }
	accounts := []*User{ source }
	if options.IntoUserID != 0 {
		into , get_err := GetUser( to , options.IntoUserID )
		if get_err != nil {
			err = get_err
			return
		}
		accounts = append( accounts , into )
	}
	owners := []uint64{}
	for _ , store := range []*db.Store{ from , to } {
		owner_id , owner_err := OwnerID( store )
		if owner_err != nil {
			err = owner_err
			return
		}
		owners = append( owners , owner_id )
	}
	for index , account := range accounts {
		if account.IsSeat() || account.ID == owners[ index ] {
			err = &Refusal{ Status: 409 , Code: "owner_seat" , Message: "an owner seat never moves, and nothing moves into one" }
			return
		}
	}
	for _ , account := range accounts {
		if account.IsService() {
			err = &Refusal{ Status: 409 , Code: "conflict" , Message: "a service account never moves, and nothing moves into one" }
			return
		}
	}
	if options.IntoUserID != 0 { return }
	account := TransferAccount{ DisplayName: source.DisplayName , Role: source.Role , ExpiresAt: source.ExpiresAt }
	account.Username = source.Username
	err = to.Read( func( tx *db.Tx ) ( tx_err error ) {
		tx_err = moveRoomTx( tx , account , options.MaxAccounts )
		return
	} )
	return
}

// moveRoomTx refuses an account the target cannot take: past its
// max_accounts (the seat not counted), or with a username it already has.
func moveRoomTx( tx *db.Tx , account TransferAccount , max_accounts int ) ( err error ) {
	if max_accounts > 0 {
		count := 0
		err = tx.ForEach( db.BucketUsers , func() any { return &User{} } , func( _ []byte , item any ) bool {
			if item.( *User ).IsSeat() == false { count++ }
			return true
		} )
		if err != nil { return }
		if count >= max_accounts {
			err = &Refusal{ Status: 409 , Code: "instance_full" , Message: "the target instance has as many accounts as it may" }
			return
		}
	}
	if account.Username != "" {
		taken , taken_err := usernameTakenTx( tx , account.Username , 0 )
		if taken_err != nil {
			err = taken_err
			return
		}
		if taken {
			err = &Refusal{ Status: 409 , Code: "conflict" , Message: "the target instance already has an account with that username" }
			return
		}
	}
	return
}

// createMovedUserTx makes the receiving account of a move from the source's
// manifest entry (INST-43): its display name, role, expiry and username.
// Nothing else is copied (AUTH-81): no password, sessions, keys or links.
func createMovedUserTx( tx *db.Tx , account TransferAccount , max_accounts int ) ( user *User , err error ) {
	if err = moveRoomTx( tx , account , max_accounts ); err != nil { return }
	if user , err = createUserTx( tx , account.DisplayName , account.Role ); err != nil { return }
	user.ExpiresAt = account.ExpiresAt
	user.Username = account.Username
	err = tx.Put( db.BucketUsers , encryption.Uint64ToBytes( user.ID ) , user )
	return
}

// MoveUserData moves user_id's data from one instance's store into
// another's: the export runs in a goroutine, writing into a pipe the import
// reads. Whichever side stops first stops the other: the import closes its
// end, so the export's next write fails and its read transaction ends; an
// export that fails closes its end with the reason, which the move answers
// rather than the import's. Run CheckMove first. Nothing is deleted here:
// the source account goes after the commit, in its own transaction
// (INST-45), which the caller does.
func MoveUserData( from *db.Store , user_id uint64 , to *db.Store , options MoveOptions ) ( report MoveReport , err error ) {
	reader , writer := io.Pipe()
	type exportDone struct {
		manifest *TransferManifest
		err      error
	}
	exported := make( chan exportDone , 1 )
	go func() {
		var manifest *TransferManifest
		export_err := ExportUserData( from , user_id , 0 , writer , func( started *TransferManifest ) { manifest = started } )
		writer.CloseWithError( export_err )
		exported <- exportDone{ manifest: manifest , err: export_err }
	}()
	import_options := TransferImportOptions{
		OnNameClash: options.OnNameClash,
		DryRun:      options.DryRun,
		MaxBytes:    math.MaxInt64,
		Room:        options.Room,
		create:      options.IntoUserID == 0,
		maxAccounts: options.MaxAccounts,
	}
	imported , import_err := ImportUserData( to , options.IntoUserID , 0 , reader , import_options )
	reader.CloseWithError( errMoveStopped )
	done := <-exported
	export_failed := done.err != nil && errors.Is( done.err , errMoveStopped ) == false
	switch {
	case import_err != nil && export_failed:
		err = done.err
	case import_err != nil:
		err = import_err
	case export_failed:
		// The import read the whole bundle, checksum and all, and committed:
		// whatever the export met after that changed nothing.
		log.Printf( "[move] account %d: the export ended with %v after the import committed" , user_id , done.err )
	}
	if err != nil { return }
	report = MoveReport{ ImportReport: imported , Exported: done.manifest }
	return
}
