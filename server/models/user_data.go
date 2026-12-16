package models

import (
	json "encoding/json"
	errors "errors"
	fmt "fmt"
	strconv "strconv"
	strings "strings"
	utf8 "unicode/utf8"

	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// Copying one account's data to another inside the same database (portal
// contract capability user_data_copy, spec AUTH-55..61): what ProjectPortal's
// "Duplicate a person" and "Import data from someone" call, through
// POST /api/admin/users/{user_id}/copy-from.
//
// The core records (sessions, keys, links, password, two-factor) are the
// template's and are never copied. What a person made inside the app is the
// app's own, so the app says what it is: each kind of record registers a part,
// in order, and the copy runs the parts one after another in one transaction.
// A later part finds the new ids of what an earlier part copied in the IDMap,
// so a playlist copied after its songs points at the copies, not the
// originals.
//
//   - RegisterUserDataRecords is the common case: a bucket whose records carry
//     user_id and a name. One call, and the copy gets new ids, the clash rule
//     and the IDMap entries.
//   - RegisterUserData takes a Copy of the app's own, for records that point
//     at other records.
//   - RegisterUserDataNotCopied says a kind of record is left behind, and why:
//     records shared between people (a game, a conversation) are not one
//     person's to copy.
//
// The template's own parts (themes, shortcuts, files) always come first,
// whatever order the app's init functions run in.

// The three answers to a record whose name the target already has.
const (
	// ClashSuffix copies it with " (from <source's display name>)" added.
	ClashSuffix = "suffix"
	// ClashMerge puts the copied items into the target's record of that
	// name, where the part supports it; elsewhere it is ClashSuffix.
	ClashMerge = "merge"
	// ClashSkip leaves it out.
	ClashSkip = "skip"

	// MaxCopyClashes is how many clashing names one part lists. A part with
	// more says so by its count alone.
	MaxCopyClashes = 50
	// defaultCopyNameMax is the limit a suffixed name is cut to when a part
	// does not give its own: a display name's.
	defaultCopyNameMax = 80
)

var (
	ErrCopySameAccount = errors.New( "from_user_id must be another account" )
	ErrCopyClashMode   = errors.New( "on_name_clash must be suffix, merge or skip" )
	// errCopyDryRun ends a dry run's transaction, so nothing it did is kept.
	errCopyDryRun = errors.New( "dry run" )
)

// ValidClashMode is true for the three answers, and for empty (ClashSuffix).
func ValidClashMode( mode string ) ( result bool ) {
	result = mode == "" || mode == ClashSuffix || mode == ClashMerge || mode == ClashSkip
	return
}

// CopyOptions is what a part's Copy is told about the copy.
type CopyOptions struct {
	// OnNameClash is ClashSuffix, ClashMerge or ClashSkip.
	OnNameClash string
	// DryRun: the transaction is thrown away at the end, so a part counts
	// and writes as usual, but writes nothing outside the database.
	DryRun bool
	// FromName is the source account's display name, for the suffix.
	FromName string
	undo *[]func()
	// transfer is the import running, for the files part's staged bytes
	// (transfer_files.go); nil in a copy.
	transfer *transferImport
}

// Undo registers fn to run when the copy is not kept: a later part failed,
// or it was a dry run. A part that writes outside the database (the files
// part's bytes) takes it back here.
func ( options CopyOptions ) Undo( fn func() ) {
	if options.undo != nil { *options.undo = append( *options.undo , fn ) }
}

// Suffix is what ClashSuffix adds to a name: " (from Alice)".
func ( options CopyOptions ) Suffix() ( suffix string ) {
	suffix = " (from " + options.FromName + ")"
	return
}

// SuffixedName is name with Suffix added, cut to limit characters (runes),
// and numbered (" (from Alice 2)") while taken says the result is in use.
func ( options CopyOptions ) SuffixedName( name string , limit int , taken func( name string ) bool ) ( result string ) {
	result = suffixedName( name , "" , options.FromName , func( text string ) bool { return utf8.RuneCountInString( text ) <= limit } , taken )
	return
}

// suffixedName puts " (from <from>)" between base and extension, cutting base
// (then the suffix) until fits, and numbers it while taken.
func suffixedName( base string , extension string , from string , fits func( string ) bool , taken func( string ) bool ) ( result string ) {
	for number := 1; number < 10000; number++ {
		suffix := " (from " + from + ")"
		if number > 1 { suffix = fmt.Sprintf( " (from %s %d)" , from , number ) }
		cut := []rune( base )
		for len( cut ) > 0 && fits( string( cut ) + suffix + extension ) == false { cut = cut[ :len( cut ) - 1 ] }
		result = string( cut ) + suffix + extension
		for fits( result ) == false && len( []rune( result ) ) > 1 {
			runes := []rune( result )
			result = string( runes[ :len( runes ) - 1 ] )
		}
		if taken == nil || taken( result ) == false { return }
	}
	return
}

// nameKey is how two names are compared for a clash: trimmed, in any case.
func nameKey( name string ) ( key string ) {
	key = strings.ToLower( strings.TrimSpace( name ) )
	return
}

// PartReport is what one part did. Name is filled in by the copy.
type PartReport struct {
	Name    string   `json:"name" jsonschema_description:"The part: a kind of record, as the app registered it."`
	Copied  int      `json:"copied" jsonschema_description:"Records copied as new ones."`
	Merged  int      `json:"merged" jsonschema_description:"Records whose items went into the target's record of the same name (on_name_clash merge)."`
	Skipped int      `json:"skipped" jsonschema_description:"Records not copied: a name clash under skip, or what the target already had of its own."`
	Clashes []string `json:"clashes" jsonschema_description:"The source's names the target already had, at most 50; the counts cover the rest."`
}

func ( PartReport ) APIName() ( name string ) { name = "UserDataPart"; return }

// Clash notes a name the target already had.
func ( report *PartReport ) Clash( name string ) {
	if len( report.Clashes ) < MaxCopyClashes { report.Clashes = append( report.Clashes , name ) }
}

// NotCopiedPart is a kind of record the app leaves behind, and why.
type NotCopiedPart struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

func ( NotCopiedPart ) APIName() ( name string ) { name = "UserDataNotCopied"; return }

// CopyReport is the whole answer: every part in registration order.
type CopyReport struct {
	DryRun    bool
	Parts     []PartReport
	NotCopied []NotCopiedPart
}

// IDMap is the new id of each record copied so far, by part: a later part
// reads it to point at the copies.
type IDMap struct {
	parts map[ string ]map[ string ]string
}

func newIDMap() ( ids *IDMap ) {
	ids = &IDMap{ parts: map[ string ]map[ string ]string{} }
	return
}

// Set records that old in part was copied as new.
func ( ids *IDMap ) Set( part string , old string , new string ) {
	if ids.parts[ part ] == nil { ids.parts[ part ] = map[ string ]string{} }
	ids.parts[ part ][ old ] = new
}

// Get is the copy of old in part; found is false when it was not copied.
func ( ids *IDMap ) Get( part string , old string ) ( new string , found bool ) {
	new , found = ids.parts[ part ][ old ]
	return
}

// SetID and GetID are Set and Get for a record whose id is a number.
func ( ids *IDMap ) SetID( part string , old uint64 , new uint64 ) {
	ids.Set( part , strconv.FormatUint( old , 10 ) , strconv.FormatUint( new , 10 ) )
}

func ( ids *IDMap ) GetID( part string , old uint64 ) ( new uint64 , found bool ) {
	text , found := ids.Get( part , strconv.FormatUint( old , 10 ) )
	if found { new , _ = strconv.ParseUint( text , 10 , 64 ) }
	return
}

// UserData is one part: a kind of record a person keeps. Copy copies from's
// records to to inside tx, and says what it did. An error undoes the whole
// copy, every part's. NotCopied, instead of Copy, leaves the part behind with
// that reason.
//
// Mirror keeps the part's records in step between two accounts (mirror.go);
// nil leaves the part out of mirrors, with NotMirrored as the reason.
// RegisterUserDataRecords fills Mirror in.
//
// Export and Import carry the part to another instance (transfer.go). Export
// writes each of user's records with out.Write, as the app keeps it; Import
// reads them back with in.Next and makes each one a new record of user's,
// with a new id, exactly as Copy does (the IDMap, the clash rule). Without
// both the part is not transferred, and the reply says "not transferable
// yet". RegisterUserDataRecords fills both in. A part with NotCopied and no
// Copy may still have both (AUTH-87): it is then never copied or mirrored,
// but moves with its owner -- records shared inside one instance and owned
// by one person, such as a board.
//
// Left removes at the source what Export carried, when the account is
// deleted because it moved away (AUTH-89): inside the delete's transaction,
// before the account goes, by the rule Export used -- what the account
// owned alone goes; what it owned and shared stays with the others, the app
// handing its ownership to one of them; what others own stays. nil keeps
// the plain delete's behaviour (AUTH-24) for the part. RegisterUserDataRecords
// fills it in.
type UserData struct {
	Name        string
	Copy        func( tx *db.Tx , from *User , to *User , ids *IDMap , options CopyOptions ) ( PartReport , error )
	NotCopied   string
	Mirror      MirrorPart
	NotMirrored string
	Export      func( tx *db.Tx , user *User , out *PartWriter ) error
	Import      func( tx *db.Tx , user *User , in *PartReader , ids *IDMap , options CopyOptions ) ( PartReport , error )
	Left        func( tx *db.Tx , user *User ) error
	// fileBytes is the files part's alone: a bundle carries the bytes of
	// every file ahead of every part's records (transfer_files.go).
	fileBytes transferBytes
}

// settingsNotMirrored is why themes and shortcuts stay out of mirrors: they
// are how a person likes the app, not what they made in it.
const settingsNotMirrored = "a setting, not data: each account keeps its own"

// userDataParts is the template's own parts, then each app part as it
// registers. A package-level value is set before any init function runs, so
// the template's always come first.
var userDataParts = templateUserData()

// templateUserData is the template's own parts. Each line goes with its
// feature.
func templateUserData() ( parts []UserData ) {
	parts = []UserData{}
	parts = append( parts , UserData{ Name: "themes" , Copy: copyThemes , NotMirrored: settingsNotMirrored , Export: exportThemes , Import: importThemes , Left: leftThemes } )
	parts = append( parts , UserData{ Name: "shortcuts" , Copy: copyShortcuts , NotMirrored: settingsNotMirrored , Export: exportShortcuts , Import: importShortcuts , Left: leftShortcuts } )
	parts = append( parts , UserData{ Name: "files" , Copy: copyFiles , Mirror: filesMirror{} , Export: exportFiles , Import: importFiles , Left: leftFiles , fileBytes: filesBytes{} } )
	return
}

// RegisterUserData adds a part after those already registered. remove takes
// it out again, for a test. A name registered twice is a mistake in the app,
// and panics at startup rather than copying the records twice.
func RegisterUserData( part UserData ) ( remove func() ) {
	for _ , each := range userDataParts {
		if each.Name == part.Name { panic( "models.RegisterUserData: " + part.Name + " is registered twice" ) }
	}
	userDataParts = append( userDataParts , part )
	remove = func() {
		for index := range userDataParts {
			if userDataParts[ index ].Name == part.Name {
				userDataParts = append( userDataParts[ :index:index ] , userDataParts[ index + 1: ]... )
				return
			}
		}
	}
	return
}

// RegisterUserDataNotCopied says a kind of record is not copied, and why. The
// reply lists it under not_copied, so whoever asked knows it was left behind.
func RegisterUserDataNotCopied( name string , reason string ) ( remove func() ) {
	remove = RegisterUserData( UserData{ Name: name , NotCopied: reason } )
	return
}

// UserDataRecords is the common case for RegisterUserDataRecords: a bucket
// whose records are JSON objects with an id (a number from NextSequence, or a
// string), the owner's user_id and a name. Records with a deleted_at are
// soft-deleted and are not copied.
type UserDataRecords struct {
	Name   string
	Bucket string
	// UserField and NameField name the owner and the name; empty is user_id
	// and name. NameMax is the name's limit in characters; 0 is 80.
	UserField string
	NameField string
	NameMax   int
}

// RegisterUserDataRecords registers a part that copies every record of from's
// in records.Bucket as a new record of to's, with a new id (the next sequence
// number, or a new random string, like the original's), the clash rule
// (merge is suffix here: a plain record has no items to merge), and the
// IDMap entry old id -> new id under records.Name. Every other field is
// copied as it is. Mirrors keep the same records in step (mirror.go), and a
// move to another instance carries them the same way (transfer.go).
func RegisterUserDataRecords( records UserDataRecords ) ( remove func() ) {
	remove = RegisterUserData( UserData{ Name: records.Name , Copy: records.copy , Mirror: records , Export: records.export , Import: records.importPart , Left: records.left } )
	return
}

// left removes every record of user's in the bucket, soft-deleted ones too:
// the account moved away and took them along (AUTH-89).
func ( records UserDataRecords ) left( tx *db.Tx , user *User ) ( err error ) {
	user_field , _ , _ := records.fields()
	_ , err = tx.DeleteWhere( records.Bucket , func() any { return &map[ string ]json.RawMessage{} } , func( _ []byte , item any ) bool {
		var owner uint64
		json.Unmarshal( ( *item.( *map[ string ]json.RawMessage ) )[ user_field ] , &owner )
		return owner == user.ID
	} )
	return
}

// fields are the owner's and the name's field, and the name's limit, with
// the defaults filled in.
func ( records UserDataRecords ) fields() ( user_field string , name_field string , limit int ) {
	user_field , name_field , limit = records.UserField , records.NameField , records.NameMax
	if user_field == "" { user_field = "user_id" }
	if name_field == "" { name_field = "name" }
	if limit <= 0 { limit = defaultCopyNameMax }
	return
}

// each visits every record of the bucket that is not soft-deleted, with its
// owner.
func ( records UserDataRecords ) each( tx *db.Tx , visit func( record map[ string ]json.RawMessage , owner uint64 ) ) ( err error ) {
	user_field , _ , _ := records.fields()
	err = tx.ForEach( records.Bucket , func() any { return &map[ string ]json.RawMessage{} } , func( _ []byte , item any ) bool {
		record := *item.( *map[ string ]json.RawMessage )
		if deleted , has := record[ "deleted_at" ]; has && string( deleted ) != "null" { return true }
		var owner uint64
		json.Unmarshal( record[ user_field ] , &owner )
		visit( record , owner )
		return true
	} )
	return
}

// namesOf is the names user's records already have, as nameKey compares them.
func ( records UserDataRecords ) namesOf( tx *db.Tx , user *User ) ( existing map[ string ]bool , err error ) {
	_ , name_field , _ := records.fields()
	existing = map[ string ]bool{}
	err = records.each( tx , func( record map[ string ]json.RawMessage , owner uint64 ) {
		if owner != user.ID { return }
		name := ""
		json.Unmarshal( record[ name_field ] , &name )
		existing[ nameKey( name ) ] = true
	} )
	return
}

func ( records UserDataRecords ) copy( tx *db.Tx , from *User , to *User , ids *IDMap , options CopyOptions ) ( report PartReport , err error ) {
	theirs := []map[ string ]json.RawMessage{}
	err = records.each( tx , func( record map[ string ]json.RawMessage , owner uint64 ) {
		if owner == from.ID { theirs = append( theirs , record ) }
	} )
	if err != nil { return }
	existing , err := records.namesOf( tx , to )
	if err != nil { return }
	taken := map[ string ]bool{}
	for name := range existing { taken[ name ] = true }
	for _ , record := range theirs {
		if err = records.add( tx , to , record , existing , taken , ids , options , &report ); err != nil { return }
	}
	return
}

// add writes record, another account's, as a new record of to's: a new id of
// the same kind as its own (the next sequence number, or a new random
// string), to as its owner, and its name by the clash rule against existing
// (to's own names) and taken (those, and the names added so far). Under skip
// a clashing record is counted and left out.
func ( records UserDataRecords ) add( tx *db.Tx , to *User , record map[ string ]json.RawMessage , existing map[ string ]bool , taken map[ string ]bool , ids *IDMap , options CopyOptions , report *PartReport ) ( err error ) {
	user_field , name_field , limit := records.fields()
	name := ""
	json.Unmarshal( record[ name_field ] , &name )
	if existing[ nameKey( name ) ] {
		report.Clash( name )
		if options.OnNameClash == ClashSkip {
			report.Skipped++
			return
		}
		name = options.SuffixedName( name , limit , func( candidate string ) bool { return taken[ nameKey( candidate ) ] } )
	}
	taken[ nameKey( name ) ] = true
	var old_id , new_id string
	var key []byte
	raw_id := record[ "id" ]
	if strings.HasPrefix( string( raw_id ) , `"` ) {
		json.Unmarshal( raw_id , &old_id )
		new_id = encryption.GenerateURLToken( 12 )
		key = []byte( new_id )
		raw_id , _ = json.Marshal( new_id )
	} else {
		number , seq_err := tx.NextSequence( records.Bucket )
		if seq_err != nil {
			err = seq_err
			return
		}
		old_id , new_id = string( raw_id ) , strconv.FormatUint( number , 10 )
		key = encryption.Uint64ToBytes( number )
		raw_id = json.RawMessage( new_id )
	}
	copied := map[ string ]json.RawMessage{}
	for field , value := range record { copied[ field ] = value }
	copied[ "id" ] = raw_id
	copied[ user_field ] , _ = json.Marshal( to.ID )
	copied[ name_field ] , _ = json.Marshal( name )
	if err = tx.Put( records.Bucket , key , copied ); err != nil { return }
	ids.Set( records.Name , old_id , new_id )
	report.Copied++
	return
}

// CopyUserData copies from_id's data to to_id, every part in one transaction:
// all of it or none. actor_id is who asks, for the owner rule (0 for the
// operator). Refusals: ErrCopySameAccount, ErrCopyClashMode, db.ErrNotFound,
// a 409 Refusal for the owner, an owner seat or a service account, and
// ErrOwnerProtected / ErrOwnerRequired from mayActOnTx on either account.
func CopyUserData( store *db.Store , to_id uint64 , from_id uint64 , actor_id uint64 , options CopyOptions ) ( report CopyReport , err error ) {
	if to_id == from_id {
		err = ErrCopySameAccount
		return
	}
	if ValidClashMode( options.OnNameClash ) == false {
		err = ErrCopyClashMode
		return
	}
	if options.OnNameClash == "" { options.OnNameClash = ClashSuffix }
	undo := []func(){}
	options.undo = &undo
	report = CopyReport{ DryRun: options.DryRun , Parts: []PartReport{} , NotCopied: []NotCopiedPart{} }
	err = store.Write( func( tx *db.Tx ) ( tx_err error ) {
		from , to := &User{} , &User{}
		if tx_err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( from_id ) , from ); tx_err != nil { return }
		if tx_err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( to_id ) , to ); tx_err != nil { return }
		owner_id , tx_err := ownerIDTx( tx )
		if tx_err != nil { return }
		for _ , user := range []*User{ from , to } {
			if user.ID == owner_id || user.IsSeat() || user.IsService() {
				tx_err = &Refusal{ Status: 409 , Code: "conflict" , Message: "the owner's account, an owner seat and a service account are never copied to or from" }
				return
			}
		}
		for _ , user := range []*User{ from , to } {
			if tx_err = mayActOnTx( tx , actor_id , user ); tx_err != nil { return }
		}
		options.FromName = from.DisplayName
		ids := newIDMap()
		for _ , part := range userDataParts {
			if part.Copy == nil {
				report.NotCopied = append( report.NotCopied , NotCopiedPart{ Name: part.Name , Reason: part.NotCopied } )
				continue
			}
			done , part_err := part.Copy( tx , from , to , ids , options )
			if part_err != nil {
				tx_err = fmt.Errorf( "copying %s: %w" , part.Name , part_err )
				return
			}
			done.Name = part.Name
			if done.Clashes == nil { done.Clashes = []string{} }
			report.Parts = append( report.Parts , done )
		}
		if options.DryRun { tx_err = errCopyDryRun }
		return
	} )
	if err != nil {
		for index := len( undo ) - 1; index >= 0; index-- { undo[ index ]() }
	}
	if errors.Is( err , errCopyDryRun ) { err = nil }
	if err != nil { report = CopyReport{} }
	return
}

// copyThemes gives to from's own list of themes, and the one in use, only
// when to follows the defaults: a list of their own is never replaced.
// Counted by theme.
func copyThemes( tx *db.Tx , from *User , to *User , ids *IDMap , options CopyOptions ) ( report PartReport , err error ) {
	if from.Themes == nil { return }
	if to.Themes != nil {
		report.Skipped = len( from.Themes )
		return
	}
	to.Themes = append( []Theme{} , from.Themes... )
	to.ThemesBuiltIns = from.ThemesBuiltIns
	if to.ThemeID == "" { to.ThemeID = from.ThemeID }
	report.Copied = len( from.Themes )
	err = tx.Put( db.BucketUsers , encryption.Uint64ToBytes( to.ID ) , to )
	return
}

// copyShortcuts gives to from's changed keys, only when to has changed none
// of their own. Counted by shortcut.
func copyShortcuts( tx *db.Tx , from *User , to *User , ids *IDMap , options CopyOptions ) ( report PartReport , err error ) {
	if len( from.Shortcuts ) == 0 { return }
	if len( to.Shortcuts ) > 0 {
		report.Skipped = len( from.Shortcuts )
		return
	}
	to.Shortcuts = map[ string ]string{}
	for action , binding := range from.Shortcuts { to.Shortcuts[ action ] = binding }
	report.Copied = len( from.Shortcuts )
	err = tx.Put( db.BucketUsers , encryption.Uint64ToBytes( to.ID ) , to )
	return
}
