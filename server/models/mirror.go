package models

import (
	json "encoding/json"
	errors "errors"
	fmt "fmt"
	sort "sort"
	strconv "strconv"
	strings "strings"
	time "time"
	utf8 "unicode/utf8"

	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// Mirrors keep one account's data copied into another, and keep the copies
// current (portal contract capability user_data_mirror, spec AUTH-69..76):
// so one account can gather what several others make, without anyone
// copying it by hand. An admin sets one up between two accounts; the people
// are not told.
//
// A mirror is built on the parts a copy uses (user_data.go). A part that can
// be mirrored has a MirrorPart: it lists one account's records, writes one,
// and deletes one. The engine here does the rest, the same for every part:
//
//   - A record the source makes is copied to the target (with the clash rule
//     for its name), and a link remembers which copy is whose.
//   - A change to the source is written to the copy; a delete deletes it.
//     Soft deletes and restores are ordinary changes.
//   - Two-way, the same goes the other way; when both sides changed since the
//     last sync, the one with the later updated_at wins (the source when
//     neither has one), and the sync counts a conflict.
//   - One-way, a copy the target deletes stays deleted (the link is dropped),
//     and a change the target makes to a copy is overwritten by the source's
//     next change.
//   - A record that arrived through a mirror is never mirrored onward, so
//     mirrors do not chain (A to B to C) or loop (A to B to A).
//
// A sync runs every part of one mirror in one transaction. The "mirrors" job
// syncs every mirror every 30 seconds (jobs.Housekeeping), and an admin can
// sync one at once.

// MirrorRecord is one record as a mirror sees it: its JSON fields.
type MirrorRecord = map[ string ]json.RawMessage

// MirrorFields says where a part's records keep their id's owner and name.
type MirrorFields struct {
	// UserField and NameField: empty is user_id and name; NameField "-" is a
	// record with no name, which never clashes.
	UserField string
	NameField string
	// Rename makes a name for a copy whose name the other side already has,
	// asking taken; nil is the copy's suffix (" (from Alice)"), cut to 80
	// characters.
	Rename func( name string , from string , taken func( string ) bool ) string
}

// MirrorPart is what a part does for a mirror. Every method runs inside the
// sync's transaction.
type MirrorPart interface {
	MirrorFields() MirrorFields
	// MirrorList is user's records, by id, deleted ones included.
	MirrorList( tx *db.Tx , user *User ) ( records map[ string ]MirrorRecord , err error )
	// MirrorWrite stores record as user's: a new record when id is "", else
	// over the record id. The engine has already set the name; the part
	// sets the id and owner, keeps what it must not take from the other
	// side, and returns what it stored. ErrMirrorSkip leaves the record out
	// of this sync.
	MirrorWrite( tx *db.Tx , user *User , id string , record MirrorRecord , sync *MirrorSync ) ( new_id string , stored MirrorRecord , err error )
	MirrorDelete( tx *db.Tx , user *User , record MirrorRecord , sync *MirrorSync ) ( err error )
}

var (
	// ErrMirrorSkip is a part saying a record cannot be copied now (a file
	// whose bytes are missing): it is counted as skipped, and tried again
	// next time.
	ErrMirrorSkip     = errors.New( "skipped" )
	ErrMirrorExists   = &Refusal{ Status: 409 , Code: "conflict" , Message: "these two accounts already have a mirror between them" }
	ErrMirrorNotFound = errors.New( "mirror not found" )
)

// MirrorSync is what a part is told while a mirror syncs.
type MirrorSync struct {
	// FromName is the display name of the account the record came from.
	FromName string
	mirror   *Mirror
	towards  uint64
	links    map[ string ]*mirrorLink
	undo     *[]func()
	after    *[]func()
}

// Other is the id, on the side being written, of the record id of part on
// the other side, when the mirror has linked the two: so a record that points
// at another (a playlist's songs) can point at the copy.
func ( sync *MirrorSync ) Other( part string , id string ) ( other string , found bool ) {
	for _ , link := range sync.links {
		if link.Part != part || link.Dropped { continue }
		if sync.towards == sync.mirror.ToUserID && link.A == id { return link.B , true }
		if sync.towards == sync.mirror.FromUserID && link.B == id { return link.A , true }
	}
	return
}

// Undo runs fn when the sync is not kept. After runs fn once it is: a part
// that deletes bytes outside the database does it there.
func ( sync *MirrorSync ) Undo( fn func() ) { *sync.undo = append( *sync.undo , fn ) }

func ( sync *MirrorSync ) After( fn func() ) { *sync.after = append( *sync.after , fn ) }

// Mirror is one mirror between two accounts.
type Mirror struct {
	ID          uint64              `json:"id"`
	FromUserID  uint64              `json:"from_user_id"`
	ToUserID    uint64              `json:"to_user_id"`
	TwoWay      bool                `json:"two_way"`
	OnNameClash string              `json:"on_name_clash"`
	CreatedBy   uint64              `json:"created_by"`
	CreatedAt   time.Time           `json:"created_at"`
	LastSyncAt  *time.Time          `json:"last_sync_at"`
	LastReport  []MirrorPartReport  `json:"last_report"`
	NotMirrored []NotCopiedPart     `json:"not_mirrored"`
	LastError   string              `json:"last_error"`
}

func ( Mirror ) APIName() ( name string ) { name = "Mirror"; return }

func ( Mirror ) APIDoc() ( text string ) { text = "A mirror: from_user_id's data kept copied into to_user_id's, and back when two_way."; return }

// MirrorPartReport is what one sync did in one part.
type MirrorPartReport struct {
	Name      string `json:"name"`
	Copied    int    `json:"copied" jsonschema_description:"New records copied to the other side."`
	Updated   int    `json:"updated" jsonschema_description:"Copies brought up to date."`
	Deleted   int    `json:"deleted" jsonschema_description:"Copies deleted because their record was."`
	Conflicts int    `json:"conflicts" jsonschema_description:"Two-way: records changed on both sides; the later change won."`
	Skipped   int    `json:"skipped" jsonschema_description:"Records left out: a name clash under skip, or one the part could not copy now."`
}

func ( MirrorPartReport ) APIName() ( name string ) { name = "MirrorPart"; return }

// mirrorLink pairs a record on the source side (A) with its copy, or
// original, on the target side (B). Origin says which side made it.
type mirrorLink struct {
	MirrorID uint64 `json:"mirror_id"`
	Part     string `json:"part"`
	A        string `json:"a"`
	B        string `json:"b"`
	AHash    string `json:"a_hash"`
	BHash    string `json:"b_hash"`
	AName    string `json:"a_name"`
	BName    string `json:"b_name"`
	Origin   string `json:"origin"`
	// Dropped: one-way, the target deleted its copy, which stays deleted.
	Dropped bool `json:"dropped,omitempty"`
}

func ( link *mirrorLink ) key() ( key []byte ) {
	key = []byte( fmt.Sprintf( "%020d|%s|%s" , link.MirrorID , link.Part , link.A ) )
	return
}

// CreateMirror sets up a mirror and runs its first sync, in one transaction.
// Refusals are CopyUserData's, plus ErrMirrorExists for two accounts that
// already have one in either direction.
func CreateMirror( store *db.Store , from_id uint64 , to_id uint64 , two_way bool , on_name_clash string , actor_id uint64 ) ( mirror *Mirror , err error ) {
	if from_id == to_id {
		err = ErrCopySameAccount
		return
	}
	if ValidClashMode( on_name_clash ) == false {
		err = ErrCopyClashMode
		return
	}
	if on_name_clash == "" { on_name_clash = ClashSuffix }
	mirror = &Mirror{ FromUserID: from_id , ToUserID: to_id , TwoWay: two_way , OnNameClash: on_name_clash , CreatedBy: actor_id , CreatedAt: time.Now().UTC() }
	err = runMirrorTx( store , func( tx *db.Tx , undo *[]func() , after *[]func() ) ( tx_err error ) {
		if _ , _ , tx_err = mirrorAccountsTx( tx , from_id , to_id , actor_id ); tx_err != nil { return }
		existing , tx_err := listMirrorsTx( tx )
		if tx_err != nil { return }
		for _ , other := range existing {
			if ( other.FromUserID == from_id && other.ToUserID == to_id ) || ( other.FromUserID == to_id && other.ToUserID == from_id ) {
				tx_err = ErrMirrorExists
				return
			}
		}
		if mirror.ID , tx_err = tx.NextSequence( db.BucketMirrors ); tx_err != nil { return }
		tx_err = syncMirrorTx( tx , mirror , undo , after )
		return
	} )
	if err != nil { mirror = nil }
	return
}

// SyncMirror brings one mirror up to date now. A failure is kept on the
// mirror (LastError) and returned.
func SyncMirror( store *db.Store , mirror_id uint64 ) ( mirror *Mirror , err error ) {
	err = runMirrorTx( store , func( tx *db.Tx , undo *[]func() , after *[]func() ) ( tx_err error ) {
		mirror = &Mirror{}
		if tx_err = tx.Get( db.BucketMirrors , encryption.Uint64ToBytes( mirror_id ) , mirror ); tx_err != nil {
			if errors.Is( tx_err , db.ErrNotFound ) { tx_err = ErrMirrorNotFound }
			return
		}
		tx_err = syncMirrorTx( tx , mirror , undo , after )
		return
	} )
	if err != nil && errors.Is( err , ErrMirrorNotFound ) == false {
		message := err.Error()
		store.UpdateValue( db.BucketMirrors , encryption.Uint64ToBytes( mirror_id ) , func() any { return &Mirror{} } , func( item any ) error {
			item.( *Mirror ).LastError = message
			return nil
		} )
		mirror = nil
	}
	return
}

// SyncAllMirrors syncs every mirror in store, each on its own, for the
// "mirrors" job. One failing does not stop the rest.
func SyncAllMirrors( store *db.Store ) ( synced int , err error ) {
	mirrors , err := ListMirrors( store , 0 )
	if err != nil { return }
	for _ , mirror := range mirrors {
		if _ , sync_err := SyncMirror( store , mirror.ID ); sync_err != nil {
			err = errors.Join( err , fmt.Errorf( "mirror %d: %w" , mirror.ID , sync_err ) )
			continue
		}
		synced++
	}
	return
}

// ListMirrors is every mirror, or those user_id is on either side of.
func ListMirrors( store *db.Store , user_id uint64 ) ( mirrors []*Mirror , err error ) {
	mirrors = []*Mirror{}
	err = store.ForEach( db.BucketMirrors , func() any { return &Mirror{} } , func( _ []byte , item any ) bool {
		mirror := item.( *Mirror )
		if user_id == 0 || mirror.FromUserID == user_id || mirror.ToUserID == user_id { mirrors = append( mirrors , mirror ) }
		return true
	} )
	return
}

// DeleteMirror ends a mirror. Its copies stay, as ordinary records of their
// accounts, unless remove_copies: then every copy it made is deleted too,
// on whichever side it was made.
func DeleteMirror( store *db.Store , mirror_id uint64 , remove_copies bool , actor_id uint64 ) ( mirror *Mirror , removed int , err error ) {
	err = runMirrorTx( store , func( tx *db.Tx , undo *[]func() , after *[]func() ) ( tx_err error ) {
		mirror = &Mirror{}
		if tx_err = tx.Get( db.BucketMirrors , encryption.Uint64ToBytes( mirror_id ) , mirror ); tx_err != nil {
			if errors.Is( tx_err , db.ErrNotFound ) { tx_err = ErrMirrorNotFound }
			return
		}
		from , to := &User{} , &User{}
		if tx.Get( db.BucketUsers , encryption.Uint64ToBytes( mirror.FromUserID ) , from ) == nil {
			if tx_err = mayActOnTx( tx , actor_id , from ); tx_err != nil { return }
		}
		if tx.Get( db.BucketUsers , encryption.Uint64ToBytes( mirror.ToUserID ) , to ) == nil {
			if tx_err = mayActOnTx( tx , actor_id , to ); tx_err != nil { return }
		}
		links , tx_err := mirrorLinksTx( tx , mirror.ID )
		if tx_err != nil { return }
		if remove_copies {
			sync := &MirrorSync{ mirror: mirror , links: map[ string ]*mirrorLink{} , undo: undo , after: after }
			for _ , part := range userDataParts {
				if part.Mirror == nil { continue }
				for _ , side := range []*User{ from , to } {
					if side.ID == 0 { continue }
					records , list_err := part.Mirror.MirrorList( tx , side )
					if list_err != nil {
						tx_err = list_err
						return
					}
					for _ , link := range links {
						if link.Part != part.Name || link.Dropped { continue }
						copy_id := link.B
						if link.Origin == "b" { copy_id = link.A }
						if ( link.Origin == "a" ) != ( side.ID == mirror.ToUserID ) { continue }
						if record , found := records[ copy_id ]; found {
							sync.towards = side.ID
							if tx_err = part.Mirror.MirrorDelete( tx , side , record , sync ); tx_err != nil { return }
							removed++
						}
					}
				}
			}
		}
		for _ , link := range links {
			if tx_err = tx.Delete( db.BucketMirrorLinks , link.key() ); tx_err != nil { return }
		}
		tx_err = tx.Delete( db.BucketMirrors , encryption.Uint64ToBytes( mirror.ID ) )
		return
	} )
	if err != nil { mirror , removed = nil , 0 }
	return
}

// deleteMirrorsForUserTx ends every mirror an account is on, inside
// DeleteUser. The copies stay with the other account.
func deleteMirrorsForUserTx( tx *db.Tx , user_id uint64 ) ( err error ) {
	mirrors , err := listMirrorsTx( tx )
	if err != nil { return }
	for _ , mirror := range mirrors {
		if mirror.FromUserID != user_id && mirror.ToUserID != user_id { continue }
		links , links_err := mirrorLinksTx( tx , mirror.ID )
		if links_err != nil { return links_err }
		for _ , link := range links {
			if err = tx.Delete( db.BucketMirrorLinks , link.key() ); err != nil { return }
		}
		if err = tx.Delete( db.BucketMirrors , encryption.Uint64ToBytes( mirror.ID ) ); err != nil { return }
	}
	return
}

// runMirrorTx runs fn in one write transaction, then the after functions if
// it was kept, or the undo ones if not.
func runMirrorTx( store *db.Store , fn func( tx *db.Tx , undo *[]func() , after *[]func() ) error ) ( err error ) {
	undo , after := []func(){} , []func(){}
	err = store.Write( func( tx *db.Tx ) error { return fn( tx , &undo , &after ) } )
	if err != nil {
		for index := len( undo ) - 1; index >= 0; index-- { undo[ index ]() }
		return
	}
	for _ , fn := range after { fn() }
	return
}

// mirrorAccountsTx loads both accounts and holds them to copy-from's rules
// (AUTH-56): neither is the owner, an owner seat or a service account, and
// the owner rule applies to both.
func mirrorAccountsTx( tx *db.Tx , from_id uint64 , to_id uint64 , actor_id uint64 ) ( from *User , to *User , err error ) {
	from , to = &User{} , &User{}
	if err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( from_id ) , from ); err != nil { return }
	if err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( to_id ) , to ); err != nil { return }
	owner_id , err := ownerIDTx( tx )
	if err != nil { return }
	for _ , user := range []*User{ from , to } {
		if user.ID == owner_id || user.IsSeat() || user.IsService() {
			err = &Refusal{ Status: 409 , Code: "conflict" , Message: "the owner's account, an owner seat and a service account are never mirrored to or from" }
			return
		}
	}
	for _ , user := range []*User{ from , to } {
		if err = mayActOnTx( tx , actor_id , user ); err != nil { return }
	}
	return
}

func listMirrorsTx( tx *db.Tx ) ( mirrors []*Mirror , err error ) {
	err = tx.ForEach( db.BucketMirrors , func() any { return &Mirror{} } , func( _ []byte , item any ) bool {
		mirrors = append( mirrors , item.( *Mirror ) )
		return true
	} )
	return
}

func mirrorLinksTx( tx *db.Tx , mirror_id uint64 ) ( links []*mirrorLink , err error ) {
	err = tx.ForEach( db.BucketMirrorLinks , func() any { return &mirrorLink{} } , func( _ []byte , item any ) bool {
		link := item.( *mirrorLink )
		if mirror_id == 0 || link.MirrorID == mirror_id { links = append( links , link ) }
		return true
	} )
	return
}

// syncMirrorTx is one sync of mirror, every part, inside tx; it stores the
// mirror with its report.
func syncMirrorTx( tx *db.Tx , mirror *Mirror , undo *[]func() , after *[]func() ) ( err error ) {
	from , to := &User{} , &User{}
	if err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( mirror.FromUserID ) , from ); err != nil { return }
	if err = tx.Get( db.BucketUsers , encryption.Uint64ToBytes( mirror.ToUserID ) , to ); err != nil { return }
	all_links , err := mirrorLinksTx( tx , 0 )
	if err != nil { return }
	own := map[ string ]*mirrorLink{}
	// arrived is every record, by account and part, that a mirror made:
	// never mirrored onward.
	arrived := map[ string ]bool{}
	mirrors , err := listMirrorsTx( tx )
	if err != nil { return }
	sides := map[ uint64 ][ 2 ]uint64{}
	for _ , each := range mirrors { sides[ each.ID ] = [ 2 ]uint64{ each.FromUserID , each.ToUserID } }
	for _ , link := range all_links {
		if link.MirrorID == mirror.ID {
			own[ string( link.key() ) ] = link
			continue
		}
		pair := sides[ link.MirrorID ]
		if link.Origin == "a" {
			arrived[ arrivedKey( pair[ 1 ] , link.Part , link.B ) ] = true
		} else {
			arrived[ arrivedKey( pair[ 0 ] , link.Part , link.A ) ] = true
		}
	}
	sync := &MirrorSync{ mirror: mirror , links: own , undo: undo , after: after }
	report := []MirrorPartReport{}
	not_mirrored := []NotCopiedPart{}
	for _ , part := range userDataParts {
		if part.Mirror == nil {
			reason := part.NotMirrored
			if reason == "" { reason = part.NotCopied }
			if reason == "" { reason = "not mirrored" }
			not_mirrored = append( not_mirrored , NotCopiedPart{ Name: part.Name , Reason: reason } )
			continue
		}
		done , part_err := syncPartTx( tx , mirror , part , from , to , sync , arrived )
		if part_err != nil {
			err = fmt.Errorf( "mirroring %s: %w" , part.Name , part_err )
			return
		}
		done.Name = part.Name
		report = append( report , done )
	}
	now := time.Now().UTC()
	mirror.LastSyncAt , mirror.LastReport , mirror.NotMirrored , mirror.LastError = &now , report , not_mirrored , ""
	err = tx.Put( db.BucketMirrors , encryption.Uint64ToBytes( mirror.ID ) , mirror )
	return
}

func arrivedKey( user_id uint64 , part string , id string ) ( key string ) {
	key = strconv.FormatUint( user_id , 10 ) + "|" + part + "|" + id
	return
}

// mirrorSide is one account's records in one part while a part syncs.
type mirrorSide struct {
	user    *User
	records map[ string ]MirrorRecord
}

// syncPartTx is the rules in the package comment, for one part.
func syncPartTx( tx *db.Tx , mirror *Mirror , part UserData , from *User , to *User , sync *MirrorSync , arrived map[ string ]bool ) ( report MirrorPartReport , err error ) {
	fields := part.Mirror.MirrorFields()
	if fields.UserField == "" { fields.UserField = "user_id" }
	if fields.NameField == "" { fields.NameField = "name" }
	a , b := &mirrorSide{ user: from } , &mirrorSide{ user: to }
	if a.records , err = part.Mirror.MirrorList( tx , from ); err != nil { return }
	if b.records , err = part.Mirror.MirrorList( tx , to ); err != nil { return }
	keys := []string{}
	for key , link := range sync.links {
		if link.Part == part.Name { keys = append( keys , key ) }
	}
	sort.Strings( keys )
	linked_a , linked_b := map[ string ]bool{} , map[ string ]bool{}
	for _ , key := range keys {
		link := sync.links[ key ]
		linked_a[ link.A ] , linked_b[ link.B ] = true , true
		a_record , a_ok := a.records[ link.A ]
		b_record , b_ok := b.records[ link.B ]
		switch {
		case link.Dropped:
			if a_ok == false { err = dropLink( tx , sync , link ) }
		case a_ok == false && b_ok == false:
			err = dropLink( tx , sync , link )
		case a_ok == false:
			sync.towards = to.ID
			if err = part.Mirror.MirrorDelete( tx , to , b_record , sync ); err == nil { err = dropLink( tx , sync , link ) }
			report.Deleted++
		case b_ok == false && mirror.TwoWay:
			sync.towards = from.ID
			if err = part.Mirror.MirrorDelete( tx , from , a_record , sync ); err == nil { err = dropLink( tx , sync , link ) }
			report.Deleted++
		case b_ok == false:
			link.Dropped = true
			err = tx.Put( db.BucketMirrorLinks , link.key() , link )
		default:
			err = syncPair( tx , mirror , part , fields , a , b , link , sync , &report )
		}
		if err != nil { return }
	}
	if err = copyNew( tx , mirror , part , fields , a , b , "a" , linked_a , linked_b , sync , arrived , &report ); err != nil { return }
	if mirror.TwoWay {
		err = copyNew( tx , mirror , part , fields , b , a , "b" , linked_b , linked_a , sync , arrived , &report )
	}
	return
}

func dropLink( tx *db.Tx , sync *MirrorSync , link *mirrorLink ) ( err error ) {
	delete( sync.links , string( link.key() ) )
	err = tx.Delete( db.BucketMirrorLinks , link.key() )
	return
}

// syncPair brings a linked pair level: whichever side changed since the last
// sync is written over the other.
func syncPair( tx *db.Tx , mirror *Mirror , part UserData , fields MirrorFields , a *mirrorSide , b *mirrorSide , link *mirrorLink , sync *MirrorSync , report *MirrorPartReport ) ( err error ) {
	a_record , b_record := a.records[ link.A ] , b.records[ link.B ]
	a_hash , a_name := mirrorHash( a_record , fields ) , mirrorName( a_record , fields )
	b_hash , b_name := mirrorHash( b_record , fields ) , mirrorName( b_record , fields )
	a_changed := a_hash != link.AHash || a_name != link.AName
	b_changed := b_hash != link.BHash || b_name != link.BName
	if mirror.TwoWay == false && a_changed == false { b_changed = false }
	if a_changed == false && b_changed == false {
		// One-way, a change the target made to its copy is only noted: the
		// source's next change overwrites it.
		if b_hash != link.BHash || b_name != link.BName {
			link.BHash , link.BName = b_hash , b_name
			err = tx.Put( db.BucketMirrorLinks , link.key() , link )
		}
		return
	}
	a_wins := a_changed
	if a_changed && b_changed && mirror.TwoWay {
		report.Conflicts++
		a_wins = laterOrEqual( a_record , b_record )
	}
	winner , loser := a , b
	winner_id , loser_id , name_changed := link.A , link.B , a_name != link.AName
	if a_wins == false {
		winner , loser = b , a
		winner_id , loser_id , name_changed = link.B , link.A , b_name != link.BName
	}
	record := cloneRecord( winner.records[ winner_id ] )
	name := mirrorName( loser.records[ loser_id ] , fields )
	if name_changed {
		name , _ = mirrorFreeName( mirror , fields , mirrorName( record , fields ) , loser , loser_id , mirrorFromName( tx , winner.user ) )
	}
	setMirrorName( record , fields , name )
	sync.towards = loser.user.ID
	sync.FromName = winner.user.DisplayName
	_ , stored , write_err := part.Mirror.MirrorWrite( tx , loser.user , loser_id , record , sync )
	if errors.Is( write_err , ErrMirrorSkip ) {
		report.Skipped++
		return
	}
	if write_err != nil {
		err = write_err
		return
	}
	loser.records[ loser_id ] = stored
	report.Updated++
	link.AHash , link.AName = mirrorHash( a.records[ link.A ] , fields ) , mirrorName( a.records[ link.A ] , fields )
	link.BHash , link.BName = mirrorHash( b.records[ link.B ] , fields ) , mirrorName( b.records[ link.B ] , fields )
	err = tx.Put( db.BucketMirrorLinks , link.key() , link )
	return
}

// copyNew copies every record of source's that no link knows, that is not
// deleted and did not arrive through a mirror, to target.
// linked and target_linked are the ids links already know on each side; a
// copy made here joins target_linked, so the other direction leaves it be.
func copyNew( tx *db.Tx , mirror *Mirror , part UserData , fields MirrorFields , source *mirrorSide , target *mirrorSide , origin string , linked map[ string ]bool , target_linked map[ string ]bool , sync *MirrorSync , arrived map[ string ]bool , report *MirrorPartReport ) ( err error ) {
	ids := []string{}
	for id := range source.records { ids = append( ids , id ) }
	sort.Strings( ids )
	for _ , id := range ids {
		record := source.records[ id ]
		if linked[ id ] || arrived[ arrivedKey( source.user.ID , part.Name , id ) ] || mirrorDeleted( record ) { continue }
		name , free := mirrorFreeName( mirror , fields , mirrorName( record , fields ) , target , "" , mirrorFromName( tx , source.user ) )
		if free == false {
			report.Skipped++
			continue
		}
		copied := cloneRecord( record )
		setMirrorName( copied , fields , name )
		sync.towards = target.user.ID
		sync.FromName = source.user.DisplayName
		new_id , stored , write_err := part.Mirror.MirrorWrite( tx , target.user , "" , copied , sync )
		if errors.Is( write_err , ErrMirrorSkip ) {
			report.Skipped++
			continue
		}
		if write_err != nil {
			err = write_err
			return
		}
		target.records[ new_id ] = stored
		target_linked[ new_id ] = true
		link := &mirrorLink{ MirrorID: mirror.ID , Part: part.Name , Origin: origin }
		if origin == "a" {
			link.A , link.B = id , new_id
			link.AHash , link.AName = mirrorHash( record , fields ) , mirrorName( record , fields )
			link.BHash , link.BName = mirrorHash( stored , fields ) , mirrorName( stored , fields )
		} else {
			link.A , link.B = new_id , id
			link.AHash , link.AName = mirrorHash( stored , fields ) , mirrorName( stored , fields )
			link.BHash , link.BName = mirrorHash( record , fields ) , mirrorName( record , fields )
		}
		sync.links[ string( link.key() ) ] = link
		if err = tx.Put( db.BucketMirrorLinks , link.key() , link ); err != nil { return }
		report.Copied++
	}
	return
}

// mirrorFreeName is name, or a name for it the target side does not have
// (other than the record self), by the mirror's clash rule. free is false
// when the rule is skip and the name is taken.
func mirrorFreeName( mirror *Mirror , fields MirrorFields , name string , target *mirrorSide , self string , from string ) ( result string , free bool ) {
	result , free = name , true
	if fields.NameField == "-" { return }
	taken := map[ string ]bool{}
	for id , record := range target.records {
		if id == self || mirrorDeleted( record ) { continue }
		taken[ nameKey( mirrorName( record , fields ) ) ] = true
	}
	if taken[ nameKey( name ) ] == false { return }
	if mirror.OnNameClash == ClashSkip {
		free = false
		return
	}
	is_taken := func( candidate string ) bool { return taken[ nameKey( candidate ) ] }
	if fields.Rename != nil {
		result = fields.Rename( name , from , is_taken )
		return
	}
	result = suffixedName( name , "" , from , func( text string ) bool { return utf8.RuneCountInString( text ) <= defaultCopyNameMax } , is_taken )
	return
}

func mirrorFromName( tx *db.Tx , user *User ) ( name string ) {
	name = user.DisplayName
	return
}

// mirrorHash is what says a record changed: its fields but the id, owner and
// name, as JSON with the keys in order.
func mirrorHash( record MirrorRecord , fields MirrorFields ) ( hash string ) {
	body := MirrorRecord{}
	for field , value := range record {
		if field == "id" || field == fields.UserField || field == fields.NameField { continue }
		body[ field ] = value
	}
	encoded , _ := json.Marshal( body )
	hash = encryption.Sha256Hex( string( encoded ) )
	return
}

func mirrorName( record MirrorRecord , fields MirrorFields ) ( name string ) {
	if fields.NameField == "-" { return }
	json.Unmarshal( record[ fields.NameField ] , &name )
	return
}

func setMirrorName( record MirrorRecord , fields MirrorFields , name string ) {
	if fields.NameField == "-" { return }
	record[ fields.NameField ] , _ = json.Marshal( name )
}

func mirrorDeleted( record MirrorRecord ) ( deleted bool ) {
	value , has := record[ "deleted_at" ]
	deleted = has && strings.TrimSpace( string( value ) ) != "null"
	return
}

func cloneRecord( record MirrorRecord ) ( clone MirrorRecord ) {
	clone = MirrorRecord{}
	for field , value := range record { clone[ field ] = value }
	return
}

// laterOrEqual is true when a's updated_at is not before b's, or either has
// none: the source wins a tie.
func laterOrEqual( a MirrorRecord , b MirrorRecord ) ( result bool ) {
	var a_time , b_time time.Time
	if json.Unmarshal( a[ "updated_at" ] , &a_time ) != nil || json.Unmarshal( b[ "updated_at" ] , &b_time ) != nil { return true }
	result = b_time.After( a_time ) == false
	return
}

// The generic MirrorPart, for RegisterUserDataRecords: a bucket of JSON
// records with an id (a NextSequence number or a random string), an owner
// and a name.

func ( records UserDataRecords ) MirrorFields() ( fields MirrorFields ) {
	limit := records.NameMax
	if limit <= 0 { limit = defaultCopyNameMax }
	fields = MirrorFields{ UserField: records.UserField , NameField: records.NameField ,
		Rename: func( name string , from string , taken func( string ) bool ) string {
			return suffixedName( name , "" , from , func( text string ) bool { return utf8.RuneCountInString( text ) <= limit } , taken )
		},
	}
	return
}

func ( records UserDataRecords ) userField() ( field string ) {
	field = records.UserField
	if field == "" { field = "user_id" }
	return
}

func ( records UserDataRecords ) MirrorList( tx *db.Tx , user *User ) ( result map[ string ]MirrorRecord , err error ) {
	result = map[ string ]MirrorRecord{}
	err = tx.ForEach( records.Bucket , func() any { return &MirrorRecord{} } , func( _ []byte , item any ) bool {
		record := *item.( *MirrorRecord )
		var owner uint64
		json.Unmarshal( record[ records.userField() ] , &owner )
		if owner == user.ID { result[ recordID( record ) ] = record }
		return true
	} )
	return
}

func ( records UserDataRecords ) MirrorWrite( tx *db.Tx , user *User , id string , record MirrorRecord , sync *MirrorSync ) ( new_id string , stored MirrorRecord , err error ) {
	stored = cloneRecord( record )
	textual := strings.HasPrefix( string( record[ "id" ] ) , `"` )
	new_id = id
	if new_id == "" && textual { new_id = encryption.GenerateURLToken( 12 ) }
	if new_id == "" {
		number , seq_err := tx.NextSequence( records.Bucket )
		if seq_err != nil {
			err = seq_err
			return
		}
		new_id = strconv.FormatUint( number , 10 )
	}
	key := []byte( new_id )
	if textual {
		stored[ "id" ] , _ = json.Marshal( new_id )
	} else {
		number , _ := strconv.ParseUint( new_id , 10 , 64 )
		key = encryption.Uint64ToBytes( number )
		stored[ "id" ] = json.RawMessage( new_id )
	}
	stored[ records.userField() ] , _ = json.Marshal( user.ID )
	err = tx.Put( records.Bucket , key , stored )
	return
}

func ( records UserDataRecords ) MirrorDelete( tx *db.Tx , user *User , record MirrorRecord , sync *MirrorSync ) ( err error ) {
	id := recordID( record )
	key := []byte( id )
	if strings.HasPrefix( string( record[ "id" ] ) , `"` ) == false {
		number , _ := strconv.ParseUint( id , 10 , 64 )
		key = encryption.Uint64ToBytes( number )
	}
	err = tx.Delete( records.Bucket , key )
	return
}

// recordID is a record's id as text, whether it is stored as a string or a
// number.
func recordID( record MirrorRecord ) ( id string ) {
	raw := record[ "id" ]
	if strings.HasPrefix( string( raw ) , `"` ) {
		json.Unmarshal( raw , &id )
		return
	}
	id = string( raw )
	return
}
