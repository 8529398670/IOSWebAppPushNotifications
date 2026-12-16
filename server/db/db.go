// Package db owns the bolt file: opening it, creating buckets, and the
// encrypt-on-write / decrypt-on-read wrapper that every model goes through.
//
// Models never touch bolt or the encryption package directly. That is what
// makes at-rest encryption a single switch instead of something each model
// has to remember, and it means the answer to "where does data get written"
// is one file.
package db

import (
	bytes "bytes"
	json "encoding/json"
	errors "errors"
	fmt "fmt"
	io "io"
	log "log"
	os "os"
	filepath "path/filepath"
	atomic "sync/atomic"
	time "time"

	bolt "go.etcd.io/bbolt"

	config "ipb/server/config"
	encryption "ipb/server/encryption"
)

var ErrNotFound = errors.New( "db: not found" )

// Bucket names. Add new ones here and to bucketNames so they are created at
// startup -- a bucket that only gets created on first write is a nil-pointer
// panic waiting for the first reader.
const (
	BucketUsers       = "users"
	BucketSessions    = "sessions"
	BucketLoginTokens = "login_tokens"
	BucketAPIKeys     = "api_keys"
	BucketInviteLinks = "invite_links"
	BucketSignInChallenges = "sign_in_challenges"
	BucketJobs        = "jobs"
	BucketWebhooks    = "webhooks"
	// BucketWebhookDeliveries is the outbox: see server/webhooks.
	BucketWebhookDeliveries = "webhook_deliveries"
	// BucketFiles describes uploads; the bytes are on disk. See models/file.go.
	BucketFiles       = "files"
	// Notifications. See the models/push_*.go files and server/push.
	BucketPushApps          = "push_apps"
	BucketPushAppMedia      = "push_app_media"
	BucketPushGroups        = "push_groups"
	BucketPushPrefs         = "push_prefs"
	BucketRecipientKeys     = "recipient_keys"
	BucketPushSubscriptions = "push_subscriptions"
	BucketPushKeys          = "push_keys"
	BucketInbox             = "push_inbox"
	BucketPushDeliveries    = "push_deliveries"
	BucketPushRepeats       = "push_repeats"
	// BucketIPNames is what the owner calls an address. See models/ip_name.go.
	BucketIPNames     = "ip_names"
	// BucketViewLinks holds read-only links to one account. See models/view_link.go.
	BucketViewLinks   = "view_links"
	// BucketMirrors and BucketMirrorLinks keep copies of one account's data
	// in another. See models/mirror.go.
	BucketMirrors     = "mirrors"
	BucketMirrorLinks = "mirror_links"
	// BucketInstances is the instance registry. Only control.db writes it;
	// it exists, empty, in every database so all of them have one shape.
	// See server/instances.
	BucketInstances   = "instances"
	BucketMeta        = "meta"
	// BucketSchema holds the schema version, unencrypted. See migrate.go.
	BucketSchema      = "schema"
)

var bucketNames = []string{ BucketUsers , BucketSessions , BucketLoginTokens , BucketAPIKeys , BucketInviteLinks , BucketSignInChallenges , BucketJobs , BucketWebhooks , BucketWebhookDeliveries , BucketFiles , BucketPushApps , BucketPushAppMedia , BucketPushGroups , BucketPushPrefs , BucketRecipientKeys , BucketPushSubscriptions , BucketPushKeys , BucketInbox , BucketPushDeliveries , BucketPushRepeats , BucketIPNames , BucketViewLinks , BucketMirrors , BucketMirrorLinks , BucketInstances , BucketMeta , BucketSchema }

type Store struct {
	bolt          *bolt.DB
	// recordKey seals every value, bound to its bucket and key (see encode).
	// It is the root key's PurposeDB subkey, not the root key itself.
	recordKey     string
	encryptAtRest bool
	// path is the database file.
	path string
	// root is the key everything this database seals derives from: secret.key
	// for control.db, the instance's own root key for an instance database
	// (encryption.InstanceRoot). Models that seal a field of their own (2FA
	// secrets, file keys, webhook secrets) take it from here, never from
	// config, so a field sealed in one instance never opens in another.
	root string
	// scope is what every credential stored here is issued for and checked
	// against: "c" for control.db, the instance id for an instance, and ""
	// for a database opened without one (tests, tools), whose credentials
	// keep the two-part shape. See CredentialScope.
	scope string
	// legacy says two-part credentials, from before instances, still resolve
	// here. Only the instance the old database became has it, and only until
	// the owner turns legacy credentials off.
	legacy atomic.Bool
	// dir is the directory the database file sits in. The scope's file
	// storage and uploads in flight live beside it (StorageDir, UploadsDir).
	dir string
}

func newStore( handle *bolt.DB , root string , encrypt_at_rest bool ) ( store *Store ) {
	store = &Store{ bolt: handle , recordKey: encryption.SubKey( root , encryption.PurposeDB ) , encryptAtRest: encrypt_at_rest , root: root }
	return
}

// SetScope names the scope this database belongs to, once, right after it is
// opened and before anything reads it. It also stops two-part credentials
// resolving here; SetLegacy turns them back on for the one database that may
// still take them.
func ( store *Store ) SetScope( scope string ) {
	store.scope = scope
	store.legacy.Store( scope == "" )
}

// Scope is "c" for control.db, the instance id for an instance, or "".
func ( store *Store ) Scope() ( result string ) {
	result = store.scope
	return
}

// SetLegacy says whether two-part credentials resolve in this database.
func ( store *Store ) SetLegacy( on bool ) {
	store.legacy.Store( on )
}

// AcceptsLegacy is whether two-part credentials resolve in this database.
func ( store *Store ) AcceptsLegacy() ( result bool ) {
	result = store.legacy.Load()
	return
}

// Root is the key this database's own sealing derives from: hand it to
// anything that seals a field or a file for records in this database.
func ( store *Store ) Root() ( result string ) {
	result = store.root
	return
}

// EncryptAtRest is whether this database seals its records.
func ( store *Store ) EncryptAtRest() ( result bool ) {
	result = store.encryptAtRest
	return
}

// Dir is the directory the database file is in.
func ( store *Store ) Dir() ( result string ) {
	result = store.dir
	return
}

// StorageDir is this scope's application files, carried by backups.
func ( store *Store ) StorageDir() ( result string ) {
	result = filepath.Join( store.dir , config.StorageDirName )
	return
}

// FilesDir holds this scope's finished uploads, inside StorageDir.
func ( store *Store ) FilesDir() ( result string ) {
	result = filepath.Join( store.StorageDir() , config.FilesDirName )
	return
}

// UploadsDir holds this scope's uploads still arriving, beside StorageDir so
// backups skip them.
func ( store *Store ) UploadsDir() ( result string ) {
	result = filepath.Join( store.dir , config.UploadsDirName )
	return
}

// FieldRekey is what moving a record to another key does to the fields a
// model seals on its own, inside the record. models sets it (models.RekeyRecord)
// so that Open can bring a database sealed the old way up to date: db cannot
// import models, which imports db.
var FieldRekey func( old_key string , new_key string ) func( bucket string , plain []byte ) ( []byte , error )

// Open creates the file if needed and makes sure every bucket exists. The
// timeout matters: bolt takes an exclusive flock, so without it a second
// process (a stray `manage` command, a container that did not fully stop)
// blocks forever instead of telling you what is wrong.
func Open( cfg *config.Config ) ( store *Store , err error ) {
	store , err = openWith( cfg.DatabasePath , cfg.SecretKey , cfg.EncryptAtRest , migrations )
	return
}

// OpenPath opens one database file sealed under root: control.db with
// secret.key, an instance's app.db with that instance's root key. Its
// storage lives beside it.
func OpenPath( path string , root string , encrypt_at_rest bool ) ( store *Store , err error ) {
	store , err = openWith( path , root , encrypt_at_rest , migrations )
	return
}

// openWith is OpenPath with the list of migrations named, so a test can bring
// its own.
func openWith( path string , root string , encrypt_at_rest bool , steps []Migration ) ( store *Store , err error ) {
	fresh := exists( path ) == false
	if fresh == false {
		if err = resealIfOld( path , root , encrypt_at_rest ); err != nil { return }
	}
	if err = os.MkdirAll( filepath.Dir( path ) , 0o700 ); err != nil { return }
	handle , err := bolt.Open( path , 0o600 , &bolt.Options{ Timeout: 5 * time.Second } )
	if err != nil {
		err = fmt.Errorf( "could not open database at %s (is another server running?): %w" , path , err )
		return
	}
	store = newStore( handle , root , encrypt_at_rest )
	store.dir = filepath.Dir( path )
	store.path = path
	// Until a scope is set, this is a database of its own: two-part
	// credentials are its only kind.
	store.legacy.Store( true )
	err = handle.Update( func( tx *bolt.Tx ) ( tx_err error ) {
		for _ , name := range bucketNames {
			if _ , tx_err = tx.CreateBucketIfNotExists( []byte( name ) ); tx_err != nil {
				return
			}
		}
		if fresh { tx_err = writeSealing( tx ) }
		return
	} )
	if err == nil {
		err = store.migrate( fresh , steps )
	}
	if err != nil {
		handle.Close()
		store = nil
	}
	return
}

// Snapshot writes a consistent copy of the database to path while the server
// goes on working: a bolt read transaction sees one fixed moment, and writers
// are not held up by it. The file keeps its encryption, so it needs the same
// key to read.
func ( store *Store ) Snapshot( path string ) ( err error ) {
	err = store.bolt.View( func( tx *bolt.Tx ) ( tx_err error ) {
		tx_err = tx.CopyFile( path , 0o600 )
		return
	} )
	return
}

// ErrInUse means another process holds the database.
var ErrInUse = errors.New( "db: the database is in use" )

// IsLocked says an open failed because another process holds the file, as
// opposed to something being wrong with the file itself.
func IsLocked( err error ) ( result bool ) {
	result = errors.Is( err , bolt.ErrTimeout )
	return
}

// Exclusive takes bolt's lock on a database file, for work that must not
// happen under a live server. release gives it back. A missing file is free,
// and so is a damaged one: bolt refuses to open it, but nothing can be
// serving it either, and repairing it by restoring is the likeliest reason to
// be here.
func Exclusive( path string ) ( release func() , err error ) {
	release = func() {}
	if _ , stat_err := os.Stat( path ); stat_err != nil { return }
	handle , open_err := bolt.Open( path , 0o600 , &bolt.Options{ Timeout: time.Second } )
	switch {
	case open_err == nil:
		release = func() { handle.Close() }
	case errors.Is( open_err , bolt.ErrTimeout ):
		err = ErrInUse
	}
	return
}

// CheckFile opens a database file that nothing is using and decodes every
// record in it, so a backup can be proved readable before it replaces
// anything.
func CheckFile( path string , secret_key string , encrypt_at_rest bool ) ( err error ) {
	handle , err := bolt.Open( path , 0o600 , &bolt.Options{ Timeout: 5 * time.Second , ReadOnly: true } )
	if err != nil { return }
	defer handle.Close()
	reader := newStore( nil , secret_key , encrypt_at_rest )
	err = handle.View( func( tx *bolt.Tx ) ( tx_err error ) {
		if readSealing( tx ) != sealingVersion {
			tx_err = ErrSealedTheOldWay
			return
		}
		tx_err = tx.ForEach( func( name []byte , bucket *bolt.Bucket ) ( bucket_err error ) {
			if string( name ) == BucketSchema { return }
			bucket_err = bucket.ForEach( func( key []byte , value []byte ) ( record_err error ) {
				if value == nil { return }
				var record any
				if record_err = reader.decode( string( name ) , key , value , &record ); record_err != nil {
					record_err = fmt.Errorf( "%s/%q: %w" , name , key , record_err )
				}
				return
			} )
			return
		} )
		return
	} )
	return
}

// Rekey rewrites a database file that nothing is using from old_key to
// new_key, in one transaction, so it is all or nothing. Every value goes
// through rewrite as plain JSON, for the fields a model encrypts a second
// time on its own (see models.RekeyRecord). With encrypt_at_rest off only
// rewrite has anything to change.
//
// A file sealed the old way (before records were bound to their place, see
// encode) is read the old way and written the new way, so the same call that
// rotates a key also brings an old database or backup up to date; old_key and
// new_key may then be the same key.
func Rekey( path string , old_key string , new_key string , encrypt_at_rest bool , rewrite func( bucket string , plain []byte ) ( []byte , error ) ) ( err error ) {
	handle , err := bolt.Open( path , 0o600 , &bolt.Options{ Timeout: 5 * time.Second } )
	if err != nil { return }
	defer handle.Close()
	reader := newStore( nil , old_key , encrypt_at_rest )
	writer := newStore( nil , new_key , encrypt_at_rest )
	err = handle.Update( func( tx *bolt.Tx ) ( tx_err error ) {
		old_way := readSealing( tx ) != sealingVersion
		tx_err = tx.ForEach( func( name []byte , bucket *bolt.Bucket ) ( bucket_err error ) {
			if string( name ) == BucketSchema { return }
			// Collected first: changing a bucket under its own cursor is the
			// one thing bolt warns about.
			changed := map[string][]byte{}
			bucket_err = bucket.ForEach( func( key []byte , value []byte ) ( record_err error ) {
				if value == nil { return }
				var plain []byte
				if old_way {
					plain , record_err = openTheOldWay( old_key , encrypt_at_rest , value )
				} else {
					plain , record_err = reader.open( string( name ) , key , value )
				}
				if record_err != nil {
					record_err = fmt.Errorf( "could not decrypt %s/%q with the old key: %w" , name , key , record_err )
					return
				}
				if plain , record_err = rewrite( string( name ) , plain ); record_err != nil {
					record_err = fmt.Errorf( "%s/%q: %w" , name , key , record_err )
					return
				}
				if plain , record_err = writer.seal( string( name ) , key , plain ); record_err != nil { return }
				// A copy: plain can still be bolt's own memory here.
				changed[ string( key ) ] = append( []byte( nil ) , plain... )
				return
			} )
			if bucket_err != nil { return }
			for key , value := range changed {
				if bucket_err = bucket.Put( []byte( key ) , value ); bucket_err != nil { return }
			}
			return
		} )
		if tx_err == nil { tx_err = writeSealing( tx ) }
		return
	} )
	return
}

// ErrSealedTheOldWay is a database file whose records are not yet bound to
// their place. Open brings it up to date by itself; CheckFile refuses it.
var ErrSealedTheOldWay = errors.New( "db: the database is sealed the old way, before records were bound to their place -- open it with this version once (the server does it at start) or pass it through Rekey" )

// sealingKey, in the schema bucket, says how values are sealed. Missing is
// the old way: secret.key itself, bound to nothing.
var sealingKey = []byte( "sealing" )

const sealingVersion = "2"

func readSealing( tx *bolt.Tx ) ( result string ) {
	bucket := tx.Bucket( []byte( BucketSchema ) )
	if bucket == nil { return }
	result = string( bucket.Get( sealingKey ) )
	return
}

func writeSealing( tx *bolt.Tx ) ( err error ) {
	bucket , err := tx.CreateBucketIfNotExists( []byte( BucketSchema ) )
	if err != nil { return }
	err = bucket.Put( sealingKey , []byte( sealingVersion ) )
	return
}

// SealedTheOldWay says whether the database file at path still needs
// bringing up to date. A file that cannot be read says no: whatever opens it
// next reports the real problem.
func SealedTheOldWay( path string ) ( result bool ) {
	handle , err := bolt.Open( path , 0o600 , &bolt.Options{ Timeout: 5 * time.Second , ReadOnly: true } )
	if err != nil { return }
	defer handle.Close()
	handle.View( func( tx *bolt.Tx ) ( tx_err error ) {
		result = readSealing( tx ) != sealingVersion
		return
	} )
	return
}

// resealIfOld brings a database sealed the old way up to date, once, before
// anything reads it: every record is opened with secret.key, bound to nothing,
// and sealed again with the PurposeDB subkey, bound to its bucket and key, and
// the fields models seal on their own move to their own subkeys. The file
// before is kept beside it, as a migration keeps it.
func resealIfOld( path string , root string , encrypt_at_rest bool ) ( err error ) {
	if SealedTheOldWay( path ) == false { return }
	kept := fmt.Sprintf( "%s.before-reseal-%s" , path , time.Now().UTC().Format( "20060102-150405" ) )
	if err = copyFile( path , kept ); err != nil {
		err = fmt.Errorf( "could not copy the database before re-sealing it: %w" , err )
		return
	}
	rewrite := func( bucket string , plain []byte ) ( []byte , error ) { return plain , nil }
	if FieldRekey != nil { rewrite = FieldRekey( root , root ) }
	if err = Rekey( path , root , root , encrypt_at_rest , rewrite ); err != nil {
		err = fmt.Errorf( "could not re-seal the database, it is unchanged (a copy is at %s): %w" , kept , err )
		return
	}
	log.Printf( "[reseal] every record is now bound to its place; the database before is kept at %s" , kept )
	return
}

// CopyFile copies a file that nothing is writing to a new path, failing if
// the target exists.
func CopyFile( source string , target string ) ( err error ) {
	err = copyFile( source , target )
	return
}

func copyFile( source string , target string ) ( err error ) {
	input , err := os.Open( source )
	if err != nil { return }
	defer input.Close()
	output , err := os.OpenFile( target , os.O_WRONLY|os.O_CREATE|os.O_EXCL , 0o600 )
	if err != nil { return }
	defer output.Close()
	if _ , err = io.Copy( output , input ); err != nil { return }
	if err = output.Sync(); err != nil { return }
	err = output.Close()
	return
}

// openTheOldWay is how a value was opened before records were bound.
func openTheOldWay( secret_key string , encrypt_at_rest bool , raw []byte ) ( plain []byte , err error ) {
	plain = raw
	if encrypt_at_rest == false { return }
	plain , err = encryption.ChaChaDecryptBytes( secret_key , raw )
	return
}

func ( store *Store ) Close() ( err error ) {
	err = store.bolt.Close()
	return
}

// boundTo is what a value is sealed to besides the key: its bucket, a zero
// byte, and its key. A value copied to another key or bucket then fails to
// open, instead of being read as that record: with the owner's users record
// copied over another account's, that account's cookie would pass as the
// owner's. Someone who can write app.db but has no secret.key (a backup, a
// restore pipeline, shared storage) can still delete records, or put back an
// older copy of the same one, but not move one.
func boundTo( bucket string , key []byte ) ( bound []byte ) {
	bound = make( []byte , 0 , len( bucket ) + 1 + len( key ) )
	bound = append( bound , bucket... )
	bound = append( bound , 0 )
	bound = append( bound , key... )
	return
}

func ( store *Store ) encode( bucket string , key []byte , value any ) ( result []byte , err error ) {
	raw , err := json.Marshal( value )
	if err != nil { return }
	result , err = store.seal( bucket , key , raw )
	return
}

// seal is encode without the JSON.
func ( store *Store ) seal( bucket string , key []byte , raw []byte ) ( result []byte , err error ) {
	result = raw
	if store.encryptAtRest == false { return }
	result , err = encryption.ChaChaEncryptBound( store.recordKey , raw , boundTo( bucket , key ) )
	return
}

func ( store *Store ) decode( bucket string , key []byte , raw []byte , out any ) ( err error ) {
	plain , err := store.open( bucket , key , raw )
	if err != nil { return }
	err = json.Unmarshal( plain , out )
	// Plain text where a sealed record was expected, or a sealed one read as
	// plain, is what server.encrypt_at_rest being changed after data was
	// written looks like, and the parser's own words do not say so.
	var syntax *json.SyntaxError
	if errors.As( err , &syntax ) {
		err = fmt.Errorf( "the stored record %s/%q is not valid JSON -- was server.encrypt_at_rest changed after data was written?: %w" , bucket , key , err )
	}
	return
}

// open is decode without the JSON: a stored value as its plain bytes.
func ( store *Store ) open( bucket string , key []byte , raw []byte ) ( plain []byte , err error ) {
	plain = raw
	if store.encryptAtRest == false { return }
	plain , err = encryption.ChaChaDecryptBound( store.recordKey , raw , boundTo( bucket , key ) )
	if err != nil {
		err = fmt.Errorf( "could not decrypt the stored record %s/%q -- is secret.key the same key it was written with, and is the record where it was written?: %w" , bucket , key , err )
	}
	return
}

// Put writes value under key. Callers pass a struct; JSON encoding and
// encryption happen here so no model has to think about either.
func ( store *Store ) Put( bucket string , key []byte , value any ) ( err error ) {
	encoded , err := store.encode( bucket , key , value )
	if err != nil { return }
	err = store.bolt.Update( func( tx *bolt.Tx ) ( tx_err error ) {
		tx_err = tx.Bucket( []byte( bucket ) ).Put( key , encoded )
		return
	} )
	return
}

// Get returns ErrNotFound rather than leaving out untouched, so callers can
// tell "no such record" apart from "record exists and is zero-valued".
func ( store *Store ) Get( bucket string , key []byte , out any ) ( err error ) {
	var raw []byte
	err = store.bolt.View( func( tx *bolt.Tx ) ( tx_err error ) {
		value := tx.Bucket( []byte( bucket ) ).Get( key )
		if value == nil {
			tx_err = ErrNotFound
			return
		}
		raw = append( []byte( nil ) , value... ) // bolt's slice is only valid inside the tx
		return
	} )
	if err != nil { return }
	err = store.decode( bucket , key , raw , out )
	return
}

func ( store *Store ) Delete( bucket string , key []byte ) ( err error ) {
	err = store.bolt.Update( func( tx *bolt.Tx ) ( tx_err error ) {
		tx_err = tx.Bucket( []byte( bucket ) ).Delete( key )
		return
	} )
	return
}

// ForEach walks a bucket in key order, decoding each value into a fresh
// instance produced by newItem. Iteration stops early if visit returns false.
func ( store *Store ) ForEach( bucket string , newItem func() any , visit func( key []byte , item any ) bool ) ( err error ) {
	err = store.bolt.View( func( tx *bolt.Tx ) ( tx_err error ) {
		cursor := tx.Bucket( []byte( bucket ) ).Cursor()
		for key , value := cursor.First(); key != nil; key , value = cursor.Next() {
			item := newItem()
			if decode_err := store.decode( bucket , key , value , item ); decode_err != nil {
				tx_err = decode_err
				return
			}
			key_copy := append( []byte( nil ) , key... )
			if visit( key_copy , item ) == false {
				return
			}
		}
		return
	} )
	return
}

// ForEachPrefix is ForEach over only the keys starting with prefix, which is
// how a bucket keyed by user reads one person's rows without decoding everyone's.
func ( store *Store ) ForEachPrefix( bucket string , prefix []byte , newItem func() any , visit func( key []byte , item any ) bool ) ( err error ) {
	err = store.bolt.View( func( tx *bolt.Tx ) ( tx_err error ) {
		cursor := tx.Bucket( []byte( bucket ) ).Cursor()
		for key , value := cursor.Seek( prefix ); key != nil && bytes.HasPrefix( key , prefix ); key , value = cursor.Next() {
			item := newItem()
			if decode_err := store.decode( bucket , key , value , item ); decode_err != nil {
				tx_err = decode_err
				return
			}
			if visit( append( []byte( nil ) , key... ) , item ) == false {
				return
			}
		}
		return
	} )
	return
}

// NextSequence hands out monotonic ids inside bolt's own transaction, so two
// concurrent creates can never collide on the same id.
func ( store *Store ) NextSequence( bucket string ) ( result uint64 , err error ) {
	err = store.bolt.Update( func( tx *bolt.Tx ) ( tx_err error ) {
		result , tx_err = tx.Bucket( []byte( bucket ) ).NextSequence()
		return
	} )
	return
}

// UpdateValue reads a record, hands it to mutate, and writes the result back
// inside a single write transaction.
//
// The obvious alternative -- Get, change the struct, Put -- has a lost update
// hiding in the gap between the two transactions: two concurrent callers both
// read the old record and the second Put silently discards the first one's
// change. Anything that edits an existing record should come through here.
func ( store *Store ) UpdateValue( bucket string , key []byte , newItem func() any , mutate func( item any ) error ) ( err error ) {
	err = store.bolt.Update( func( tx *bolt.Tx ) ( tx_err error ) {
		target := tx.Bucket( []byte( bucket ) )
		raw := target.Get( key )
		if raw == nil {
			tx_err = ErrNotFound
			return
		}
		item := newItem()
		if tx_err = store.decode( bucket , key , raw , item ); tx_err != nil { return }
		if tx_err = mutate( item ); tx_err != nil { return }
		encoded , encode_err := store.encode( bucket , key , item )
		if encode_err != nil {
			tx_err = encode_err
			return
		}
		tx_err = target.Put( key , encoded )
		return
	} )
	return
}

// DeleteWhere removes every record in a bucket that match reports true for,
// inside a single write transaction.
//
// Written the obvious way -- a read pass that collects keys, then one Delete
// per key -- this is two problems at once. It is N write transactions and N
// fsyncs where one would do, and because bolt allows a single writer at a
// time, a purge over a large bucket becomes a queue that every request
// handler waiting to write sits behind. It is also wrong: a record that
// starts matching between the read pass and the deletes is missed, which for
// session revocation means a session created mid-sweep outlives the account
// it belongs to.
func ( store *Store ) DeleteWhere( bucket string , newItem func() any , match func( key []byte , item any ) bool ) ( removed int , err error ) {
	err = store.bolt.Update( func( tx *bolt.Tx ) ( tx_err error ) {
		target := tx.Bucket( []byte( bucket ) )
		doomed := [][]byte{}
		cursor := target.Cursor()
		for key , value := cursor.First(); key != nil; key , value = cursor.Next() {
			item := newItem()
			if decode_err := store.decode( bucket , key , value , item ); decode_err != nil {
				tx_err = decode_err
				return
			}
			if match( key , item ) {
				doomed = append( doomed , append( []byte( nil ) , key... ) )
			}
		}
		// Deleting through the cursor while iterating is legal in bolt, but
		// where the cursor lands afterwards is subtle enough to be worth
		// avoiding. Collecting first costs one slice and keeps this
		// obviously correct -- and it is still one transaction either way.
		for _ , key := range doomed {
			if tx_err = target.Delete( key ); tx_err != nil { return }
		}
		removed = len( doomed )
		return
	} )
	if err != nil { removed = 0 }
	return
}

// Update exposes a raw bolt read/write transaction. Prefer Write, which
// gives the same atomicity with encoding and encryption handled for you.
func ( store *Store ) Update( fn func( tx *bolt.Tx ) error ) ( err error ) {
	err = store.bolt.Update( fn )
	return
}

// Tx is one write transaction with the same record API as Store, for the
// operations that have to be atomic across several records or buckets:
// turning a login link into a session, disabling an account together with
// every credential it holds, checking an API key quota and inserting the key.
//
// bolt allows a single writer at a time, so whatever runs inside Write sees
// no other write interleave with it. That is the whole point -- and also the
// cost: keep slow work (bcrypt, network calls) outside, because every other
// writer waits for this one to finish.
type Tx struct {
	store *Store
	tx    *bolt.Tx
}

// Store is the database this transaction belongs to.
func ( tx *Tx ) Store() ( store *Store ) {
	store = tx.store
	return
}

func ( store *Store ) Write( fn func( tx *Tx ) error ) ( err error ) {
	err = store.bolt.Update( func( raw *bolt.Tx ) ( tx_err error ) {
		tx_err = fn( &Tx{ store: store , tx: raw } )
		return
	} )
	return
}

// OnCommit runs fn once this transaction has committed, and never if it
// rolls back: for what lives outside the database and must go only with the
// records that point at it (a file's bytes).
func ( tx *Tx ) OnCommit( fn func() ) {
	tx.tx.OnCommit( fn )
}

// Read is Write for reading only: one consistent snapshot of every bucket,
// for as long as fn runs, which holds up no writer. Put, Delete and
// NextSequence inside it fail. A reader that stays open for long (an account
// export streaming its files) only delays the database file growing, which
// waits for open readers.
func ( store *Store ) Read( fn func( tx *Tx ) error ) ( err error ) {
	err = store.bolt.View( func( raw *bolt.Tx ) ( tx_err error ) {
		tx_err = fn( &Tx{ store: store , tx: raw } )
		return
	} )
	return
}

func ( tx *Tx ) Get( bucket string , key []byte , out any ) ( err error ) {
	value := tx.tx.Bucket( []byte( bucket ) ).Get( key )
	if value == nil {
		err = ErrNotFound
		return
	}
	err = tx.store.decode( bucket , key , value , out )
	return
}

func ( tx *Tx ) Put( bucket string , key []byte , value any ) ( err error ) {
	encoded , err := tx.store.encode( bucket , key , value )
	if err != nil { return }
	err = tx.tx.Bucket( []byte( bucket ) ).Put( key , encoded )
	return
}

func ( tx *Tx ) Delete( bucket string , key []byte ) ( err error ) {
	err = tx.tx.Bucket( []byte( bucket ) ).Delete( key )
	return
}

// NextSequence is Store.NextSequence inside this transaction, for a record
// that has to be created together with something else -- a user and the
// owner marker that names it, for one.
func ( tx *Tx ) NextSequence( bucket string ) ( result uint64 , err error ) {
	result , err = tx.tx.Bucket( []byte( bucket ) ).NextSequence()
	return
}

// ForEach is Store.ForEach inside this transaction.
func ( tx *Tx ) ForEach( bucket string , newItem func() any , visit func( key []byte , item any ) bool ) ( err error ) {
	cursor := tx.tx.Bucket( []byte( bucket ) ).Cursor()
	for key , value := cursor.First(); key != nil; key , value = cursor.Next() {
		item := newItem()
		if err = tx.store.decode( bucket , key , value , item ); err != nil { return }
		if visit( append( []byte( nil ) , key... ) , item ) == false { return }
	}
	return
}

// DeleteWhere is Store.DeleteWhere inside this transaction.
func ( tx *Tx ) DeleteWhere( bucket string , newItem func() any , match func( key []byte , item any ) bool ) ( removed int , err error ) {
	doomed := [][]byte{}
	err = tx.ForEach( bucket , newItem , func( key []byte , item any ) bool {
		if match( key , item ) {
			doomed = append( doomed , key )
		}
		return true
	} )
	if err != nil { return }
	target := tx.tx.Bucket( []byte( bucket ) )
	for _ , key := range doomed {
		if err = target.Delete( key ); err != nil { return }
	}
	removed = len( doomed )
	return
}

// EncodeValue and DecodeValue are encode and decode for a raw bolt
// transaction (Update): the value is sealed to bucket and key, so it must be
// written exactly there.
func ( store *Store ) EncodeValue( bucket string , key []byte , value any ) ( result []byte , err error ) {
	result , err = store.encode( bucket , key , value )
	return
}

func ( store *Store ) DecodeValue( bucket string , key []byte , raw []byte , out any ) ( err error ) {
	err = store.decode( bucket , key , raw , out )
	return
}
