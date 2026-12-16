package models

import (
	tar "archive/tar"
	bufio "bufio"
	bytes "bytes"
	gzip "compress/gzip"
	json "encoding/json"
	errors "errors"
	fmt "fmt"
	io "io"
	reflect "reflect"
	strings "strings"
	time "time"
	utf8 "unicode/utf8"

	config "ipb/server/config"
	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// Moving one account to another instance of this app (portal contract
// capability account_transfer, spec AUTH-79..88): what ProjectPortal's "Move
// to another instance" calls. A copy (user_data.go) cannot do it: the two
// databases have different root keys and nothing refers across them. So the
// source exports a bundle, the portal relays it unchanged, and the target
// imports it into an account it already has.
//
// A bundle is a gzip'd tar, in this order:
//
//	manifest.json             what the bundle holds (TransferManifest)
//	files/<file id>           the plain bytes of each of the account's files
//	parts/<part>.jsonl        one JSON object per line, one file per part
//
// The parts are the copy's (user_data.go): each one says how its records
// leave (Export) and enter (Import). A part without them stays behind and
// the reply says so; the rest of the account still moves.
//
// Export reads one snapshot and streams the bundle as it makes it, so it is
// never whole in memory or on disk. Import reads the body as a stream too:
// the manifest first, and nothing more if it is refused; then the file bytes,
// each sealed under a new id and key into uploads/ as it arrives, before the
// transaction opens; then every part's records in one transaction, all or
// none. Only after the commit do the files move into storage/files/. A
// failure anywhere removes every staged file.
//
// A path in the tar never reaches the disk: an entry only says which source
// file the bytes are, and the bytes are written under a new random id.

const (
	// TransferFormat is the bundle format this build writes, and the newest it
	// reads. A new optional manifest field does not raise it; removing a
	// field or changing what one means does.
	TransferFormat = 1
	// TransferMediaType is the bundle's Content-Type, both ways.
	TransferMediaType = "application/x-transfer+gzip"
	// DefaultTransferMaxBytes is transfer.max_bytes when nothing sets it.
	DefaultTransferMaxBytes = int64( 2 ) << 30
	// NotTransferableYet is why a part with no Export or Import stays behind.
	NotTransferableYet = "not transferable yet"

	transferManifestName = "manifest.json"
	// transferManifestMax is the most a manifest may be: it lists parts.
	transferManifestMax = 1 << 20
	// transferLineMax is the longest one record may be.
	transferLineMax = 64 << 20
	// transferNameMax is the longest file id or part name an entry may carry.
	transferNameMax = 255
)

// ErrTransferTooLarge is a bundle past transfer.max_bytes, as sent or as
// unpacked.
var ErrTransferTooLarge = &Refusal{ Status: 413 , Code: "too_large" , Message: "the bundle is larger than transfer.max_bytes allows" }

// BadBundle is the refusal of a bundle that is not well formed (AUTH-82):
// what an Import returns for a record it cannot take.
func BadBundle( message string ) ( err error ) {
	err = &Refusal{ Status: 400 , Code: "bad_bundle" , Message: "not a bundle this app can read: " + message }
	return
}

// TransferManifest is manifest.json.
type TransferManifest struct {
	Format         int             `json:"format"`
	App            string          `json:"app"`
	ExportedAt     time.Time       `json:"exported_at"`
	Account        TransferAccount `json:"account"`
	Parts          []ExportedPart  `json:"parts"`
	NotTransferred []NotCopiedPart `json:"not_transferred"`
}

// TransferAccount is the exported account, so the portal can make one like
// it on the other side.
type TransferAccount struct {
	ID          uint64     `json:"id"`
	DisplayName string     `json:"display_name"`
	Role        string     `json:"role"`
	Username    string     `json:"username,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at"`
}

// ExportedPart is one part in the manifest: how many lines its file has.
type ExportedPart struct {
	Name    string `json:"name"`
	Records int    `json:"records"`
}

// ImportedPart is what one part of an import did.
type ImportedPart struct {
	Name     string   `json:"name" jsonschema_description:"The part: a kind of record, as the app registered it."`
	Imported int      `json:"imported" jsonschema_description:"Records imported as new ones."`
	Merged   int      `json:"merged" jsonschema_description:"Records whose items went into the account's record of the same name (on_name_clash merge)."`
	Skipped  int      `json:"skipped" jsonschema_description:"Records not imported: a name clash under skip, what the account already had of its own, or a file whose bytes the bundle does not hold."`
	Clashes  []string `json:"clashes" jsonschema_description:"The bundle's names the account already had, at most 50; the counts cover the rest."`
}

func ( ImportedPart ) APIName() ( name string ) { name = "TransferPart"; return }

// ImportReport is the whole answer to an import: every part in
// registration order, and what was not transferred.
type ImportReport struct {
	DryRun         bool
	Parts          []ImportedPart
	NotTransferred []NotCopiedPart
	// FromName is the exported account's display name, from the manifest.
	FromName string
	// UserID is the receiving account; a move (move.go) may have created
	// it, and on a dry run that would have created one it is 0.
	UserID  uint64
	Created bool
}

// TransferImportOptions is how an import runs.
type TransferImportOptions struct {
	// OnNameClash is ClashSuffix (empty), ClashMerge or ClashSkip.
	OnNameClash string
	// DryRun reads the whole bundle, runs every part and keeps nothing.
	DryRun bool
	// MaxBytes is transfer.max_bytes: the most read, as sent and as unpacked.
	MaxBytes int64
	// Room is how many more file bytes the instance may hold (its
	// storage_bytes, INST-32); negative is no limit.
	Room int64
	// create makes the receiving account from the manifest, in the import's
	// transaction, instead of reading user_id (a move, INST-43), held to
	// maxAccounts (0 is no limit).
	create      bool
	maxAccounts int
}

// transferBytes carries the files part's bytes (transfer_files.go): out
// ahead of the records, and in, staged, before the transaction.
type transferBytes interface {
	export( tx *db.Tx , user *User , archive *tar.Writer , when time.Time ) error
	stage( state *transferImport , id string , size int64 , plain io.Reader ) error
}

// transferReason is why a part is not transferred, or "" when it is.
func transferReason( part UserData ) ( reason string ) {
	switch {
	case part.Export != nil && part.Import != nil:
		// Moves, even when copying leaves it behind (AUTH-87): a board shared
		// inside one instance is still its owner's to take along.
	case part.Copy == nil && part.NotCopied != "":
		reason = part.NotCopied
	default:
		reason = NotTransferableYet
	}
	return
}

// transferAccountTx is the account an export or import is about, once the
// refusals both share have passed (AUTH-80): it exists, it is not the owner,
// an owner seat or a service account, and the actor may act on it.
func transferAccountTx( tx *db.Tx , user_id uint64 , actor_id uint64 ) ( user *User , err error ) {
	found := &User{}
	if err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( user_id ) , found ); err != nil { return }
	owner_id , err := ownerIDTx( tx )
	if err != nil { return }
	if found.ID == owner_id || found.IsSeat() || found.IsService() {
		err = &Refusal{ Status: 409 , Code: "conflict" , Message: "the owner's account, an owner seat and a service account are never exported or imported" }
		return
	}
	if err = mayActOnTx( tx , actor_id , found ); err != nil { return }
	user = found
	return
}

// CheckTransferAccount runs the refusals an export and an import share, for
// a route that has more to check before it reads anything: db.ErrNotFound, a
// 409 Refusal, ErrOwnerProtected or ErrOwnerRequired.
func CheckTransferAccount( store *db.Store , user_id uint64 , actor_id uint64 ) ( err error ) {
	err = store.Read( func( tx *db.Tx ) ( tx_err error ) {
		_ , tx_err = transferAccountTx( tx , user_id , actor_id )
		return
	} )
	return
}

// PartWriter is where a part's Export writes its records: Write each one as
// the app keeps it, a JSON object. An export runs every Export twice in the
// same snapshot, once to count and once to write, so an Export must write
// the same records both times.
type PartWriter struct {
	out     io.Writer
	records int
	size    int64
}

// Write adds one record, a line of JSON.
func ( out *PartWriter ) Write( record any ) ( err error ) {
	line , err := json.Marshal( record )
	if err != nil { return }
	if len( line ) == 0 || line[ 0 ] != '{' {
		err = errors.New( "a part's record must be a JSON object" )
		return
	}
	line = append( line , '\n' )
	if out.out != nil {
		if _ , err = out.out.Write( line ); err != nil { return }
	}
	out.records++
	out.size += int64( len( line ) )
	return
}

// PartReader is where a part's Import reads the records the bundle has for
// it, one at a time:
//
//	for in.Next( &record ) { ... }
//
// Next fills record in (reset to its zero value first) and is false at the
// end, or at a line that is not a JSON object of record's shape; Err says
// which. The import refuses the bundle then, whatever Import returned.
type PartReader struct {
	name   string
	source *bufio.Reader
	lines  int
	done   bool
	err    error
	// fail turns an error reading the bundle into its refusal.
	fail func( err error ) error
}

// Next reads the next record into record, a pointer.
func ( in *PartReader ) Next( record any ) ( ok bool ) {
	if in.done || in.err != nil { return }
	line , err := in.line()
	if err != nil {
		in.err = err
		return
	}
	if line == nil {
		in.done = true
		return
	}
	if line[ 0 ] != '{' || json.Valid( line ) == false {
		in.err = BadBundle( fmt.Sprintf( "line %d of parts/%s.jsonl is not a JSON object" , in.lines + 1 , in.name ) )
		return
	}
	if value := reflect.ValueOf( record ); value.Kind() == reflect.Pointer && value.IsNil() == false {
		value.Elem().Set( reflect.Zero( value.Elem().Type() ) )
	}
	if json.Unmarshal( line , record ) != nil {
		in.err = BadBundle( fmt.Sprintf( "line %d of parts/%s.jsonl is not a %s record" , in.lines + 1 , in.name , in.name ) )
		return
	}
	in.lines++
	ok = true
	return
}

// Err is why Next stopped early: nil at the end of the part.
func ( in *PartReader ) Err() ( err error ) {
	err = in.err
	return
}

// line is the next line without its newline, nil at the end.
func ( in *PartReader ) line() ( line []byte , err error ) {
	for {
		chunk , read_err := in.source.ReadSlice( '\n' )
		line = append( line , chunk... )
		if len( line ) > transferLineMax {
			err = BadBundle( fmt.Sprintf( "a line of parts/%s.jsonl is too long" , in.name ) )
			return
		}
		if errors.Is( read_err , bufio.ErrBufferFull ) { continue }
		if read_err != nil && errors.Is( read_err , io.EOF ) == false {
			err = in.fail( read_err )
			return
		}
		line = bytes.TrimRight( line , "\r\n" )
		if len( line ) == 0 && read_err != nil {
			line = nil
			return
		}
		if len( line ) == 0 {
			err = BadBundle( fmt.Sprintf( "line %d of parts/%s.jsonl is empty" , in.lines + 1 , in.name ) )
		}
		return
	}
}

// drain reads, and checks, whatever records Import left.
func ( in *PartReader ) drain() {
	for in.Next( &map[ string ]json.RawMessage{} ) {}
}

// ExportUserData writes user_id's bundle to out, read from one snapshot.
// actor_id is who asks, for the owner rule. started is called with the
// manifest once the account has passed the refusals and before the first
// byte is written: an error before it is a refusal (as CheckTransferAccount),
// one after it a stream cut short. Nothing changes at the source.
func ExportUserData( store *db.Store , user_id uint64 , actor_id uint64 , out io.Writer , started func( manifest *TransferManifest ) ) ( err error ) {
	err = store.Read( func( tx *db.Tx ) ( tx_err error ) {
		user , tx_err := transferAccountTx( tx , user_id , actor_id )
		if tx_err != nil { return }
		manifest := &TransferManifest{
			Format:         TransferFormat,
			App:            config.AppSlug,
			ExportedAt:     time.Now().UTC().Truncate( time.Second ),
			Account:        TransferAccount{ ID: user.ID , DisplayName: user.DisplayName , Role: user.Role , ExpiresAt: user.ExpiresAt },
			Parts:          []ExportedPart{},
			NotTransferred: []NotCopiedPart{},
		}
		manifest.Account.Username = user.Username
		// The first pass counts, so the manifest can lead and each part's
		// tar entry can say its size before its records are written.
		moving := []UserData{}
		sizes := map[ string ]int64{}
		for _ , part := range userDataParts {
			if reason := transferReason( part ); reason != "" {
				manifest.NotTransferred = append( manifest.NotTransferred , NotCopiedPart{ Name: part.Name , Reason: reason } )
				continue
			}
			counted := &PartWriter{}
			if tx_err = part.Export( tx , user , counted ); tx_err != nil {
				tx_err = fmt.Errorf( "exporting %s: %w" , part.Name , tx_err )
				return
			}
			manifest.Parts = append( manifest.Parts , ExportedPart{ Name: part.Name , Records: counted.records } )
			sizes[ part.Name ] = counted.size
			moving = append( moving , part )
		}
		started( manifest )
		zipped := gzip.NewWriter( out )
		archive := tar.NewWriter( zipped )
		encoded , tx_err := json.Marshal( manifest )
		if tx_err != nil { return }
		if tx_err = writeTransferEntry( archive , transferManifestName , int64( len( encoded ) ) , manifest.ExportedAt ); tx_err != nil { return }
		if _ , tx_err = archive.Write( encoded ); tx_err != nil { return }
		for _ , part := range moving {
			if part.fileBytes == nil { continue }
			if tx_err = part.fileBytes.export( tx , user , archive , manifest.ExportedAt ); tx_err != nil { return }
		}
		for index , part := range moving {
			if manifest.Parts[ index ].Records == 0 { continue }
			if tx_err = writeTransferEntry( archive , "parts/" + part.Name + ".jsonl" , sizes[ part.Name ] , manifest.ExportedAt ); tx_err != nil { return }
			written := &PartWriter{ out: archive }
			if tx_err = part.Export( tx , user , written ); tx_err != nil {
				tx_err = fmt.Errorf( "exporting %s: %w" , part.Name , tx_err )
				return
			}
			if written.size != sizes[ part.Name ] {
				tx_err = fmt.Errorf( "exporting %s: it wrote %d bytes, then %d" , part.Name , sizes[ part.Name ] , written.size )
				return
			}
		}
		if tx_err = archive.Close(); tx_err != nil { return }
		tx_err = zipped.Close()
		return
	} )
	return
}

// writeTransferEntry starts one regular file in the bundle.
func writeTransferEntry( archive *tar.Writer , name string , size int64 , when time.Time ) ( err error ) {
	err = archive.WriteHeader( &tar.Header{ Typeflag: tar.TypeReg , Name: name , Size: size , Mode: 0o600 , ModTime: when } )
	return
}

// cappedReader stops reading past left bytes: ErrTransferTooLarge, and over
// says so to whoever sees the error wrapped.
type cappedReader struct {
	source io.Reader
	left   int64
	over   bool
}

func ( capped *cappedReader ) Read( into []byte ) ( count int , err error ) {
	if capped.left <= 0 {
		// One byte more says whether there is more at all.
		var probe [ 1 ]byte
		if count , err = capped.source.Read( probe[ : ] ); count > 0 {
			capped.over = true
			count , err = 0 , ErrTransferTooLarge
		}
		return
	}
	if int64( len( into ) ) > capped.left { into = into[ :capped.left ] }
	count , err = capped.source.Read( into )
	capped.left -= int64( count )
	return
}

// transferImport is one import as it runs.
type transferImport struct {
	store   *db.Store
	options TransferImportOptions
	sent    *cappedReader
	opened  *cappedReader
	// staged is each files/ entry by its source id: where its bytes were
	// sealed, under which new id and key (transfer_files.go).
	staged map[ string ]*stagedFile
	order  []string
	used   int64
}

// fail is the refusal for err, met reading the bundle: too_large past the
// cap, the refusal itself when it is one, bad_bundle for anything else the
// gzip or tar reader says.
func ( state *transferImport ) fail( err error ) ( result error ) {
	var refusal *Refusal
	switch {
	case state.sent.over || state.opened.over || errors.Is( err , ErrTransferTooLarge ):
		result = ErrTransferTooLarge
	case errors.As( err , &refusal ):
		result = err
	case errors.Is( err , io.EOF ) || errors.Is( err , io.ErrUnexpectedEOF ):
		result = BadBundle( "it ends early" )
	default:
		result = BadBundle( "it is not a gzip'd tar (" + err.Error() + ")" )
	}
	return
}

// next is the next entry, checked (AUTH-82): a regular file, named files/<id>
// or parts/<name>.jsonl, never twice. nil at the end.
func ( state *transferImport ) next( archive *tar.Reader , seen map[ string ]bool ) ( header *tar.Header , err error ) {
	header , err = archive.Next()
	if errors.Is( err , io.EOF ) {
		header , err = nil , nil
		return
	}
	if err != nil {
		header , err = nil , state.fail( err )
		return
	}
	name := header.Name
	switch {
	case header.Typeflag != tar.TypeReg:
		err = BadBundle( fmt.Sprintf( "%q is not a plain file" , name ) )
	case seen[ name ]:
		err = BadBundle( fmt.Sprintf( "%q is in it twice" , name ) )
	case name == transferManifestName:
		err = BadBundle( "manifest.json must be the first entry" )
	default:
		id , is_file := strings.CutPrefix( name , "files/" )
		part , is_part := strings.CutPrefix( name , "parts/" )
		part , is_part = strings.CutSuffix( part , ".jsonl" )
		if ( is_file && transferEntryName( id ) ) || ( is_part && transferEntryName( part ) ) { break }
		err = BadBundle( fmt.Sprintf( "%q is not a path a bundle has" , name ) )
	}
	if err != nil {
		header = nil
		return
	}
	seen[ name ] = true
	return
}

// transferEntryName is a file id or part name an entry may carry: one path
// element, nothing that climbs or hides, never a path of its own.
func transferEntryName( name string ) ( result bool ) {
	if name == "" || name == "." || name == ".." || len( name ) > transferNameMax || utf8.ValidString( name ) == false { return }
	for _ , character := range name {
		if character == '/' || character == '\\' || character < 0x20 || character == 0x7f { return }
	}
	result = true
	return
}

// readManifest reads and checks manifest.json, the first entry, before
// anything else is read (AUTH-82).
func ( state *transferImport ) readManifest( archive *tar.Reader ) ( manifest *TransferManifest , err error ) {
	header , err := archive.Next()
	if err != nil {
		if errors.Is( err , io.EOF ) { err = BadBundle( "it is empty" ) } else { err = state.fail( err ) }
		return
	}
	if header.Name != transferManifestName {
		err = BadBundle( "manifest.json must be the first entry" )
		return
	}
	if header.Typeflag != tar.TypeReg || header.Size > transferManifestMax {
		err = BadBundle( "manifest.json is not a plain file of at most 1 MiB" )
		return
	}
	raw , err := io.ReadAll( archive )
	if err != nil {
		err = state.fail( err )
		return
	}
	found := &TransferManifest{}
	if json.Unmarshal( raw , found ) != nil {
		err = BadBundle( "manifest.json does not parse" )
		return
	}
	switch {
	case found.Format < 1:
		err = BadBundle( "manifest.json has no format" )
	case found.Format > TransferFormat:
		err = &Refusal{ Status: 409 , Code: "format_unsupported" , Message: fmt.Sprintf( "the bundle is format %d and this version of the app reads up to %d: update the app first" , found.Format , TransferFormat ) }
	case found.App != config.AppSlug:
		err = &Refusal{ Status: 409 , Code: "app_mismatch" , Message: fmt.Sprintf( "the bundle is from %q, not this app (%s)" , found.App , config.AppSlug ) }
	case strings.TrimSpace( found.Account.DisplayName ) == "":
		err = BadBundle( "manifest.json names no account" )
	}
	if err != nil { return }
	listed := map[ string ]bool{}
	for _ , part := range found.Parts {
		if transferEntryName( part.Name ) == false || listed[ part.Name ] || part.Records < 0 {
			err = BadBundle( "manifest.json lists its parts wrongly" )
			return
		}
		listed[ part.Name ] = true
	}
	for _ , part := range found.Parts {
		if registeredPart( part.Name ) == nil {
			err = &Refusal{ Status: 409 , Code: "unknown_part" , Message: fmt.Sprintf( "the bundle has records of %s, which this version of the app does not know: update the app first" , part.Name ) }
			return
		}
	}
	manifest = found
	return
}

// registeredPart is the part of that name, or nil.
func registeredPart( name string ) ( found *UserData ) {
	for index := range userDataParts {
		if userDataParts[ index ].Name == name { found = &userDataParts[ index ] }
	}
	return
}

// ImportUserData reads a bundle from body into user_id's account. actor_id
// is who asks, for the owner rule. Refusals: those of CheckTransferAccount,
// ErrCopyClashMode, and a Refusal for the bundle (bad_bundle,
// format_unsupported, app_mismatch, unknown_part, too_large,
// instance_quota).
func ImportUserData( store *db.Store , user_id uint64 , actor_id uint64 , body io.Reader , options TransferImportOptions ) ( report ImportReport , err error ) {
	if ValidClashMode( options.OnNameClash ) == false {
		err = ErrCopyClashMode
		return
	}
	if options.OnNameClash == "" { options.OnNameClash = ClashSuffix }
	if options.MaxBytes <= 0 { options.MaxBytes = DefaultTransferMaxBytes }
	state := &transferImport{ store: store , options: options , staged: map[ string ]*stagedFile{} }
	undo := []func(){}
	defer func() {
		if err != nil || options.DryRun {
			for index := len( undo ) - 1; index >= 0; index-- { undo[ index ]() }
			state.unstage()
		}
		if err != nil { report = ImportReport{} }
	}()
	state.sent , state.opened = &cappedReader{ source: body , left: options.MaxBytes } , &cappedReader{}
	zipped , err := gzip.NewReader( state.sent )
	if err != nil {
		err = state.fail( err )
		return
	}
	state.opened = &cappedReader{ source: zipped , left: options.MaxBytes }
	archive := tar.NewReader( state.opened )
	manifest , err := state.readManifest( archive )
	if err != nil { return }
	records := map[ string ]int{}
	for _ , part := range manifest.Parts { records[ part.Name ] = part.Records }

	// The file bytes come first, and are staged before the transaction.
	seen := map[ string ]bool{ transferManifestName: true }
	header , err := state.next( archive , seen )
	for err == nil && header != nil && strings.HasPrefix( header.Name , "files/" ) {
		if err = state.stage( strings.TrimPrefix( header.Name , "files/" ) , header.Size , archive ); err != nil { break }
		header , err = state.next( archive , seen )
	}
	if err != nil { return }

	// Then every part's records, in one transaction.
	copy_options := CopyOptions{ OnNameClash: options.OnNameClash , DryRun: options.DryRun , FromName: strings.TrimSpace( manifest.Account.DisplayName ) , undo: &undo , transfer: state }
	done := map[ string ]ImportedPart{}
	var receiving uint64
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		var user *User
		if options.create {
			user , tx_err = createMovedUserTx( tx , manifest.Account , options.maxAccounts )
		} else {
			user , tx_err = transferAccountTx( tx , user_id , actor_id )
		}
		if tx_err != nil { return }
		receiving = user.ID
		ids := newIDMap()
		read := map[ string ]bool{}
		for header != nil {
			name , is_part := strings.CutPrefix( header.Name , "parts/" )
			if is_part == false {
				tx_err = BadBundle( "every files/ entry must come before every parts/ entry" )
				return
			}
			name = strings.TrimSuffix( name , ".jsonl" )
			wanted , listed := records[ name ]
			if listed == false {
				tx_err = BadBundle( fmt.Sprintf( "parts/%s.jsonl is not in the manifest" , name ) )
				return
			}
			part := registeredPart( name )
			in := &PartReader{ name: name , source: bufio.NewReaderSize( archive , 64 << 10 ) , fail: state.fail }
			if transferReason( *part ) == "" {
				result , part_err := part.Import( tx , user , in , ids , copy_options )
				if in.err != nil {
					tx_err = in.err
					return
				}
				if part_err != nil {
					var refusal *Refusal
					if errors.As( part_err , &refusal ) { tx_err = part_err } else { tx_err = fmt.Errorf( "importing %s: %w" , name , part_err ) }
					return
				}
				if result.Clashes == nil { result.Clashes = []string{} }
				done[ name ] = ImportedPart{ Name: name , Imported: result.Copied , Merged: result.Merged , Skipped: result.Skipped , Clashes: result.Clashes }
			}
			in.drain()
			if in.err != nil {
				tx_err = in.err
				return
			}
			if in.lines != wanted {
				tx_err = BadBundle( fmt.Sprintf( "parts/%s.jsonl has %d records and the manifest says %d" , name , in.lines , wanted ) )
				return
			}
			read[ name ] = true
			if header , tx_err = state.next( archive , seen ); tx_err != nil { return }
		}
		for _ , part := range manifest.Parts {
			if part.Records > 0 && read[ part.Name ] == false {
				tx_err = BadBundle( fmt.Sprintf( "parts/%s.jsonl is missing" , part.Name ) )
				return
			}
		}
		if unclaimed := state.unclaimed(); unclaimed != "" {
			tx_err = BadBundle( fmt.Sprintf( "no file record names files/%s" , unclaimed ) )
			return
		}
		// What follows the tar, read to its end, so the gzip checksum is
		// checked too.
		if _ , tail_err := io.Copy( io.Discard , state.opened ); tail_err != nil {
			tx_err = state.fail( tail_err )
			return
		}
		if options.DryRun { tx_err = errCopyDryRun }
		return
	} )
	if errors.Is( err , errCopyDryRun ) { err = nil }
	if err != nil { return }
	if options.DryRun == false { state.keep() }
	report = ImportReport{ DryRun: options.DryRun , Parts: []ImportedPart{} , NotTransferred: []NotCopiedPart{} , FromName: copy_options.FromName , UserID: receiving , Created: options.create }
	if options.DryRun && options.create { report.UserID = 0 }
	report.Parts , report.NotTransferred = importAnswer( manifest , done )
	return
}

// importAnswer is the reply's two lists (AUTH-86), in registration order:
// every part this app transfers that the bundle did not leave behind, and
// every part that stayed behind, on either side. A part the source left
// behind that this app does not know comes last, in the manifest's order.
func importAnswer( manifest *TransferManifest , done map[ string ]ImportedPart ) ( parts []ImportedPart , behind []NotCopiedPart ) {
	parts , behind = []ImportedPart{} , []NotCopiedPart{}
	left := map[ string ]string{}
	for _ , part := range manifest.NotTransferred { left[ part.Name ] = part.Reason }
	for _ , part := range userDataParts {
		reason := transferReason( part )
		if reason == "" {
			if source_reason , stayed := left[ part.Name ]; stayed { reason = source_reason }
		}
		delete( left , part.Name )
		if reason != "" {
			behind = append( behind , NotCopiedPart{ Name: part.Name , Reason: reason } )
			continue
		}
		result , found := done[ part.Name ]
		if found == false { result = ImportedPart{ Name: part.Name , Clashes: []string{} } }
		parts = append( parts , result )
	}
	for _ , part := range manifest.NotTransferred {
		if _ , unknown := left[ part.Name ]; unknown {
			behind = append( behind , part )
			delete( left , part.Name )
		}
	}
	return
}

// stage takes the bytes of one files/ entry: through the files part, or,
// without one, refused, since no record could name them.
func ( state *transferImport ) stage( id string , size int64 , plain io.Reader ) ( err error ) {
	var carrier transferBytes
	for _ , part := range userDataParts {
		if part.fileBytes != nil { carrier = part.fileBytes }
	}
	if carrier == nil {
		err = BadBundle( fmt.Sprintf( "no file record names files/%s" , id ) )
		return
	}
	if size > state.options.MaxBytes {
		err = ErrTransferTooLarge
		return
	}
	err = carrier.stage( state , id , size , plain )
	return
}

// stagedFile is one files/ entry as it was staged.
type stagedFile struct {
	// id and key are the new file's: its bytes are in uploads/<id>, sealed
	// under key (nothing is written on a dry run).
	id      string
	key     string
	size    int64
	written bool
	// claimed is set by the record that names it, kept by one that was
	// imported.
	claimed bool
	kept    bool
}

// unclaimed is a staged source id no record named, or "".
func ( state *transferImport ) unclaimed() ( id string ) {
	for _ , source := range state.order {
		if state.staged[ source ].claimed == false { return source }
	}
	return
}

// themesRecord is the themes part's one line: the account's own list, which
// built-in themes it has seen, and the one in use.
type themesRecord struct {
	Themes         []Theme `json:"themes"`
	ThemesBuiltIns int     `json:"themes_builtins"`
	ThemeID        string  `json:"theme_id,omitempty"`
}

func exportThemes( tx *db.Tx , user *User , out *PartWriter ) ( err error ) {
	if user.Themes == nil { return }
	err = out.Write( themesRecord{ Themes: user.Themes , ThemesBuiltIns: user.ThemesBuiltIns , ThemeID: user.ThemeID } )
	return
}

// importThemes gives user the bundle's list only when user follows the
// defaults, as a copy does. Counted by theme.
func importThemes( tx *db.Tx , user *User , in *PartReader , ids *IDMap , options CopyOptions ) ( report PartReport , err error ) {
	record := &themesRecord{}
	for in.Next( record ) {
		// A bundle is checked whether or not this account takes the line.
		themes , clean_err := CleanThemes( record.Themes )
		if clean_err == nil { clean_err = CleanThemeBuiltIns( record.ThemesBuiltIns ) }
		if clean_err == nil && record.ThemeID != "" && ValidThemeID( record.ThemeID ) == false { clean_err = errors.New( "not a theme id" ) }
		if clean_err != nil {
			err = BadBundle( "themes: " + clean_err.Error() )
			return
		}
		if user.Themes != nil {
			report.Skipped += len( themes )
			continue
		}
		user.Themes , user.ThemesBuiltIns = themes , record.ThemesBuiltIns
		if user.ThemeID == "" { user.ThemeID = record.ThemeID }
		report.Copied += len( themes )
		if err = tx.Put( db.BucketUsers , encryption.Uint64ToBytes( user.ID ) , user ); err != nil { return }
	}
	return
}
// leftThemes clears user's own list when the account moved away (AUTH-89).
// It lives in the account's record, which the delete then removes.
func leftThemes( tx *db.Tx , user *User ) ( err error ) {
	user.Themes , user.ThemesBuiltIns , user.ThemeID = nil , 0 , ""
	err = tx.Put( db.BucketUsers , encryption.Uint64ToBytes( user.ID ) , user )
	return
}

// shortcutsRecord is the shortcuts part's one line: the keys the account
// changed, by action.
type shortcutsRecord struct {
	Shortcuts map[ string ]string `json:"shortcuts"`
}

func exportShortcuts( tx *db.Tx , user *User , out *PartWriter ) ( err error ) {
	if len( user.Shortcuts ) == 0 { return }
	err = out.Write( shortcutsRecord{ Shortcuts: user.Shortcuts } )
	return
}

// importShortcuts gives user the bundle's keys only when user has changed
// none, as a copy does. Counted by shortcut.
func importShortcuts( tx *db.Tx , user *User , in *PartReader , ids *IDMap , options CopyOptions ) ( report PartReport , err error ) {
	record := &shortcutsRecord{}
	for in.Next( record ) {
		if len( record.Shortcuts ) == 0 { continue }
		// A bundle is checked whether or not this account takes the line.
		if check_err := ValidShortcuts( record.Shortcuts ); check_err != nil {
			err = BadBundle( "shortcuts: " + check_err.Error() )
			return
		}
		if len( user.Shortcuts ) > 0 {
			report.Skipped += len( record.Shortcuts )
			continue
		}
		user.Shortcuts = record.Shortcuts
		report.Copied += len( record.Shortcuts )
		if err = tx.Put( db.BucketUsers , encryption.Uint64ToBytes( user.ID ) , user ); err != nil { return }
	}
	return
}
// leftShortcuts clears user's changed keys when the account moved away
// (AUTH-89). They live in the account's record, which the delete removes.
func leftShortcuts( tx *db.Tx , user *User ) ( err error ) {
	user.Shortcuts = nil
	err = tx.Put( db.BucketUsers , encryption.Uint64ToBytes( user.ID ) , user )
	return
}

// export writes each of user's records as it is kept, soft-deleted ones
// left out, as a copy leaves them.
func ( records UserDataRecords ) export( tx *db.Tx , user *User , out *PartWriter ) ( err error ) {
	var write_err error
	err = records.each( tx , func( record map[ string ]json.RawMessage , owner uint64 ) {
		if owner == user.ID && write_err == nil { write_err = out.Write( record ) }
	} )
	if err == nil { err = write_err }
	return
}

// importPart makes each record a new one of user's, as a copy does: a new
// id of the same kind, user as the owner, the clash rule, the IDMap entry.
func ( records UserDataRecords ) importPart( tx *db.Tx , user *User , in *PartReader , ids *IDMap , options CopyOptions ) ( report PartReport , err error ) {
	existing , err := records.namesOf( tx , user )
	if err != nil { return }
	taken := map[ string ]bool{}
	for name := range existing { taken[ name ] = true }
	record := map[ string ]json.RawMessage{}
	for in.Next( &record ) {
		raw_id := bytes.TrimSpace( record[ "id" ] )
		var number uint64
		if ( len( raw_id ) == 0 || raw_id[ 0 ] != '"' ) && json.Unmarshal( raw_id , &number ) != nil {
			err = BadBundle( fmt.Sprintf( "a %s record has no id" , records.Name ) )
			return
		}
		if deleted , has := record[ "deleted_at" ]; has && string( deleted ) != "null" {
			report.Skipped++
			continue
		}
		if err = records.add( tx , user , record , existing , taken , ids , options , &report ); err != nil { return }
	}
	return
}
