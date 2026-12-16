package instances

import (
	fmt "fmt"
	log "log"
	os "os"
	filepath "path/filepath"
	strings "strings"
	time "time"

	config "ipb/server/config"
	db "ipb/server/db"
	models "ipb/server/models"
)

// journalName is written in the app dir when a move starts, holding the
// instance id it is moving to, and removed when it is done. A move cut short
// resumes into the same instance from wherever it stopped, so storage moved
// before the cut is never left behind in a half-made instance.
const journalName = "instances.moving"

// legacyName is what the first instance is called after the move.
const legacyName = "Default"

// MoveLegacy turns a server from before instances -- one app.db, no
// control.db -- into one with a single instance (spec INST-40):
//
//  1. app.db is copied into instances/<iid>/ and re-sealed there under the
//     instance's root key, its own sealed fields (two-factor secrets, file
//     keys, webhook secrets) with it. File bytes are not rewritten: only
//     their keys, which live in the records, are.
//  2. control.db is made beside it. The owner moves into it with the same
//     name, username, password and two-factor, and the owner's account in the
//     instance becomes its owner seat, keeping its id, sessions and keys.
//  3. storage/ and uploads/ move into the instance.
//  4. control.db takes its real name: from here on the server is moved.
//  5. app.db is renamed app.db.before-instances-<stamp>, and kept.
//
// Everyone else keeps their role; nobody becomes an instance admin. Two-part
// credentials -- every link, key and cookie handed out before -- keep working
// in this one instance until the owner turns them off.
//
// With dry_run it only says what it would do.
func MoveLegacy( cfg *config.Config , dry_run bool ) ( err error ) {
	control_path := ControlPath( cfg.AppDir )
	if exists( control_path ) {
		if dry_run { fmt.Println( "Nothing to move: control.db exists, this server already has instances." ) }
		return
	}
	if exists( cfg.DatabasePath ) == false {
		if dry_run { fmt.Println( "Nothing to move: there is no app.db." ) }
		return
	}
	journal := filepath.Join( cfg.AppDir , journalName )
	iid := ""
	if raw , read_err := os.ReadFile( journal ); read_err == nil {
		iid = strings.TrimSpace( string( raw ) )
		if ValidIID( iid ) == false {
			err = fmt.Errorf( "%s does not hold an instance id; remove it to start the move again" , journal )
			return
		}
	}
	if dry_run {
		return describeMove( cfg , iid )
	}
	if iid == "" {
		iid = NewIID()
		if err = os.WriteFile( journal , []byte( iid + "\n" ) , 0o600 ); err != nil { return }
	}
	log.Printf( "[instances] moving %s into instance %s" , cfg.DatabasePath , iid )
	if err = moveLegacy( cfg , iid ); err != nil {
		err = fmt.Errorf( "moving the database into instance %s stopped, and resumes at the next start (app.db is untouched): %w" , iid , err )
		return
	}
	os.Remove( journal )
	log.Printf( "[instances] done: %s is instance %s; control.db holds the owner" , legacyName , iid )
	return
}

func moveLegacy( cfg *config.Config , iid string ) ( err error ) {
	stamp := time.Now().UTC().Format( "20060102-150405" )
	dir := Dir( cfg.AppDir , iid )
	if err = os.MkdirAll( dir , 0o700 ); err != nil { return }
	root := Root( cfg.SecretKey , iid )

	// 1. The instance database: a copy, re-sealed, then given its name. A
	// copy left half re-sealed by a cut is started again. Rekey also reads a
	// database sealed the old way, so one that old moves in the same start.
	instance_path := DatabasePath( cfg.AppDir , iid )
	if exists( instance_path ) == false {
		partial := instance_path + ".partial"
		os.Remove( partial )
		if err = db.CopyFile( cfg.DatabasePath , partial ); err != nil { return }
		if err = db.Rekey( partial , cfg.SecretKey , root , cfg.EncryptAtRest , models.RekeyRecord( cfg.SecretKey , root ) ); err != nil { return }
		if err = os.Rename( partial , instance_path ); err != nil { return }
	}

	// 2. control.db, made under a temporary name.
	control_partial := ControlPath( cfg.AppDir ) + ".partial"
	os.Remove( control_partial )
	instance , err := db.OpenPath( instance_path , root , cfg.EncryptAtRest )
	if err != nil { return }
	instance.SetScope( iid )
	control , err := db.OpenPath( control_partial , cfg.SecretKey , cfg.EncryptAtRest )
	if err != nil {
		instance.Close()
		return
	}
	control.SetScope( ControlScope )
	_ , err = models.MoveOwnerToControl( instance , control )
	if err == nil {
		row := Instance{ IID: iid , Name: legacyName , Status: StatusActive , CreatedAt: time.Now().UTC() }
		err = control.Write( func( tx *db.Tx ) ( tx_err error ) {
			if tx_err = tx.Put( db.BucketInstances , []byte( iid ) , &row ); tx_err != nil { return }
			if tx_err = tx.Put( db.BucketMeta , []byte( metaLegacyInstance ) , iid ); tx_err != nil { return }
			tx_err = tx.Put( db.BucketMeta , []byte( metaLegacyCredentials ) , true )
			return
		} )
	}
	instance.Close()
	control.Close()
	if err != nil { return }

	// 3. Files: renamed, not copied, so nothing is ever in two places.
	for _ , name := range []string{ config.StorageDirName , config.UploadsDirName } {
		from , to := filepath.Join( cfg.AppDir , name ) , filepath.Join( dir , name )
		if _ , stat_err := os.Stat( from ); stat_err != nil { continue }
		if _ , stat_err := os.Stat( to ); stat_err == nil {
			err = fmt.Errorf( "both %s and %s exist; move one aside and start again" , from , to )
			return
		}
		if err = os.Rename( from , to ); err != nil { return }
	}

	// 4. From here on, the server is moved.
	if err = os.Rename( control_partial , ControlPath( cfg.AppDir ) ); err != nil { return }

	// 5. The old database stays, under a name nothing opens.
	err = os.Rename( cfg.DatabasePath , fmt.Sprintf( "%s.before-instances-%s" , cfg.DatabasePath , stamp ) )
	return
}

// describeMove reads a copy: opening app.db itself would bring an old one up
// to date, and a dry run changes nothing.
func describeMove( cfg *config.Config , iid string ) ( err error ) {
	scratch , err := os.MkdirTemp( cfg.AppDir , "instances.dry-run-" )
	if err != nil { return }
	defer os.RemoveAll( scratch )
	copy_path := filepath.Join( scratch , config.DatabaseFileName )
	release , err := db.Exclusive( cfg.DatabasePath )
	if err != nil { return }
	err = db.CopyFile( cfg.DatabasePath , copy_path )
	release()
	if err != nil { return }
	if err = db.Rekey( copy_path , cfg.SecretKey , cfg.SecretKey , cfg.EncryptAtRest , models.RekeyRecord( cfg.SecretKey , cfg.SecretKey ) ); err != nil { return }
	store , err := db.OpenPath( copy_path , cfg.SecretKey , cfg.EncryptAtRest )
	if err != nil { return }
	defer store.Close()
	users , err := models.ListUsers( store )
	if err != nil { return }
	owner_id , err := models.OwnerID( store )
	if err != nil { return }
	owner := "(none)"
	for _ , user := range users {
		if user.ID == owner_id { owner = fmt.Sprintf( "%s (id %d)" , user.DisplayName , user.ID ) }
	}
	if iid == "" { iid = "a new instance id" }
	fmt.Printf( "Would move %s into %s, named %q (%s).\n" , cfg.DatabasePath , Dir( cfg.AppDir , "<iid>" ) , legacyName , iid )
	fmt.Printf( "  accounts:  %d, keeping their roles\n" , len( users ) )
	fmt.Printf( "  owner:     %s moves to control.db; their account in the instance becomes its owner seat\n" , owner )
	fmt.Printf( "  files:     %s and %s move into the instance\n" , filepath.Join( cfg.AppDir , config.StorageDirName ) , filepath.Join( cfg.AppDir , config.UploadsDirName ) )
	fmt.Printf( "  kept:      %s.before-instances-<stamp>\n" , cfg.DatabasePath )
	fmt.Println( "  links, keys and browsers from before keep working in this instance until the owner turns that off." )
	return
}
