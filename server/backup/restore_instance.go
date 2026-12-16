package backup

import (
	tar "archive/tar"
	gzip "compress/gzip"
	json "encoding/json"
	errors "errors"
	fmt "fmt"
	io "io"
	os "os"
	path "path"
	filepath "path/filepath"
	strings "strings"
	time "time"

	config "ipb/server/config"
	db "ipb/server/db"
	encryption "ipb/server/encryption"
	instances "ipb/server/instances"
	models "ipb/server/models"
)

// Restoring one instance (spec INST-38) puts an instance export (INST-37)
// back into the instance it came from, while the server keeps serving every
// other instance. Everything that can fail runs first, in a staging folder:
// the file is unpacked, its key found, its database moved onto this
// container's key and read back whole. Only then is the instance taken
// offline, its database and files swapped by renames, and brought back.
//
// The instance keeps its registry row as it is now: its name, limits and
// sign-in overrides are the owner's current choices, not the export's. Its
// activity log stays too, as what happened is still what happened.
//
// What was there is kept beside it, as instances/<iid>.before-restore-<time>,
// so a restore can be undone by hand. Nothing reads that folder: it is not
// shaped like an instance id.

// offlineWait is how long a restore waits for requests already inside the
// instance to finish before it gives up and leaves it as it was.
var offlineWait = 30 * time.Second

// InstanceRestoreOptions says what to restore. KeyFile is the secret.key the
// export was made under, for one made before a key rotation.
type InstanceRestoreOptions struct {
	From    string
	IID     string
	KeyFile string
}

// InstanceRestoreResult says what changed and where the previous data went.
type InstanceRestoreResult struct {
	Manifest ExportManifest `json:"manifest"`
	Rekeyed  bool           `json:"rekeyed"`
	Saved    string         `json:"saved"`
}

// RestoreInstance puts the export at options.From back into its instance.
// options.IID, when set, must name the instance the export holds: it is the
// caller saying which instance it means to replace.
func RestoreInstance( manager *instances.Manager , cfg *config.Config , options InstanceRestoreOptions ) ( result InstanceRestoreResult , err error ) {
	staging , err := os.MkdirTemp( manager.AppDir() , ".restore-instance-*" )
	if err != nil { return }
	defer os.RemoveAll( staging )

	if err = unpackExport( options.From , staging ); err != nil { return }
	manifest , err := readExportManifest( staging )
	if err != nil { return }
	result.Manifest = manifest
	iid := manifest.Instance
	if options.IID != "" && options.IID != iid {
		err = fmt.Errorf( "this file holds instance %s, not %s" , iid , options.IID )
		return
	}
	if manifest.EncryptAtRest != cfg.EncryptAtRest {
		err = fmt.Errorf( "this export has encrypt_at_rest %v and config.yaml says %v -- set server.encrypt_at_rest to match it first" , manifest.EncryptAtRest , cfg.EncryptAtRest )
		return
	}
	instance , known := manager.Get( iid )
	switch {
	case known == false:
		err = fmt.Errorf( "this container has no instance %s" , iid )
	case instance.Status == instances.StatusPurged:
		err = instances.ErrPurged
	case instance.Status == instances.StatusArchived:
		err = fmt.Errorf( "instance %s is archived: bring it back first" , iid )
	case instance.Status != instances.StatusActive:
		err = fmt.Errorf( "instance %s is %s" , iid , instance.Status )
	}
	if err != nil { return }

	old_root , err := exportRoot( manifest , staging , cfg , options.KeyFile )
	if err != nil { return }
	new_root := instances.Root( cfg.SecretKey , iid )
	staged_database := filepath.Join( staging , databaseName )
	if old_root != new_root || db.SealedTheOldWay( staged_database ) {
		if err = db.Rekey( staged_database , old_root , new_root , cfg.EncryptAtRest , models.RekeyRecord( old_root , new_root ) ); err != nil {
			err = fmt.Errorf( "could not move this export onto the current key, nothing was changed: %w" , err )
			return
		}
		result.Rekeyed = old_root != new_root
	}
	if err = db.CheckFile( staged_database , new_root , cfg.EncryptAtRest ); err != nil {
		err = fmt.Errorf( "this export does not read back, nothing was changed: %w" , err )
		return
	}

	back , err := manager.TakeOffline( iid , offlineWait )
	if err != nil { return }
	defer func() {
		if back_err := back(); back_err != nil { err = errors.Join( err , back_err ) }
	}()
	result.Saved , err = swapInstance( instances.Dir( manager.AppDir() , iid ) , staging , now().UTC().Format( stampLayout ) )
	return
}

// exportRoot is the root the export's records are sealed under: from a
// secret.key named on the command line, from this container's own key, or
// from the instance key packed inside it. The first two are settled by the
// manifest's fingerprint; the packed one by reading the database back.
func exportRoot( manifest ExportManifest , staging string , cfg *config.Config , key_file string ) ( root string , err error ) {
	iid := manifest.Instance
	if key_file != "" {
		key , read_err := config.ReadSecret( key_file )
		if read_err != nil {
			err = read_err
			return
		}
		if encryption.KeyFingerprint( key ) != manifest.KeyFingerprint {
			err = fmt.Errorf( "%s is not the key for this export: it needs the key with fingerprint %s" , key_file , manifest.KeyFingerprint )
			return
		}
		root = instances.Root( key , iid )
		return
	}
	if encryption.KeyFingerprint( cfg.SecretKey ) == manifest.KeyFingerprint {
		root = instances.Root( cfg.SecretKey , iid )
		return
	}
	if packed , read_err := os.ReadFile( filepath.Join( staging , instanceKeyName ) ); read_err == nil {
		candidate := strings.TrimSpace( string( packed ) )
		if candidate != "" && db.CheckFile( filepath.Join( staging , databaseName ) , candidate , cfg.EncryptAtRest ) == nil {
			root = candidate
			return
		}
		err = errors.New( "the instance key in this export does not open its database" )
		return
	}
	err = fmt.Errorf(
		"this export was made with a different key (fingerprint %s) and secret.key is %s.\n"+
			"  Pass the key it was made with: -key-file path/to/secret.key.retired-<date>" ,
		manifest.KeyFingerprint , encryption.KeyFingerprint( cfg.SecretKey ) )
	return
}

// swapInstance moves the instance's database and files aside and the staged
// ones in, by renames only. A failure half way puts back what it moved. The
// log folder is not touched.
func swapInstance( home string , staging string , stamp string ) ( saved string , err error ) {
	saved = home + ".before-restore-" + stamp
	if err = os.Mkdir( saved , 0o700 ); err != nil { return }
	type move struct{ from , to string }
	done := []move{}
	undo := func() {
		for index := len( done ) - 1; index >= 0; index-- {
			os.Rename( done[ index ].to , done[ index ].from )
		}
		os.Remove( saved )
		saved = ""
	}
	step := func( from string , to string ) ( step_err error ) {
		if step_err = os.Rename( from , to ); step_err == nil { done = append( done , move{ from , to } ) }
		return
	}
	for _ , name := range []string{ databaseName , config.StorageDirName } {
		if _ , stat_err := os.Stat( filepath.Join( home , name ) ); stat_err != nil { continue }
		if err = step( filepath.Join( home , name ) , filepath.Join( saved , name ) ); err != nil {
			undo()
			return
		}
	}
	if err = step( filepath.Join( staging , databaseName ) , filepath.Join( home , databaseName ) ); err != nil {
		undo()
		return
	}
	staged_storage := filepath.Join( staging , storageName )
	if _ , stat_err := os.Stat( staged_storage ); stat_err == nil {
		err = step( staged_storage , filepath.Join( home , config.StorageDirName ) )
	} else {
		err = os.MkdirAll( filepath.Join( home , config.StorageDirName ) , 0o700 )
	}
	if err != nil { undo() }
	return
}

// exportMember checks one archive entry's name against the names an export
// holds, as memberPath does for a backup.
func exportMember( name string ) ( result string , ok bool ) {
	trimmed := strings.TrimSuffix( name , "/" )
	if trimmed == "" || strings.Contains( trimmed , "\\" ) || path.IsAbs( trimmed ) || path.Clean( trimmed ) != trimmed {
		return
	}
	switch {
	case trimmed == manifestName , trimmed == instanceRowName , trimmed == databaseName , trimmed == instanceKeyName , trimmed == storageName:
		ok = true
	case strings.HasPrefix( trimmed , storageName + "/" ):
		ok = true
	}
	if ok { result = trimmed }
	return
}

func unpackExport( source string , staging string ) ( err error ) {
	handle , err := os.Open( source )
	if err != nil { return }
	defer handle.Close()
	zipped , err := gzip.NewReader( handle )
	if err != nil {
		err = fmt.Errorf( "%s is not an instance export: %w" , source , err )
		return
	}
	defer zipped.Close()
	archive := tar.NewReader( zipped )
	for {
		header , next_err := archive.Next()
		if errors.Is( next_err , io.EOF ) { return }
		if next_err != nil {
			err = fmt.Errorf( "%s is damaged: %w" , source , next_err )
			return
		}
		member , ok := exportMember( header.Name )
		if ok == false {
			err = fmt.Errorf( "%s holds an entry an instance export never contains: %q" , source , header.Name )
			return
		}
		destination := filepath.Join( staging , filepath.FromSlash( member ) )
		switch header.Typeflag {
		case tar.TypeDir:
			err = os.MkdirAll( destination , 0o700 )
		case tar.TypeReg:
			err = extract( archive , destination )
		default:
			err = fmt.Errorf( "%s holds %q, which is neither a file nor a folder" , source , header.Name )
		}
		if err != nil { return }
	}
}

func readExportManifest( staging string ) ( manifest ExportManifest , err error ) {
	raw , err := os.ReadFile( filepath.Join( staging , manifestName ) )
	if err != nil {
		err = errors.New( "this file has no manifest.json, so it is not an instance export" )
		return
	}
	if err = json.Unmarshal( raw , &manifest ); err != nil {
		err = fmt.Errorf( "this export's manifest cannot be read: %w" , err )
		return
	}
	switch {
	case manifest.Instance == "":
		err = errors.New( "this file is a whole backup, not one instance: use restore" )
	case instances.ValidIID( manifest.Instance ) == false:
		err = fmt.Errorf( "this export names an instance %q that cannot be one" , manifest.Instance )
	case manifest.Format < 2 || manifest.Format > formatVersion:
		err = fmt.Errorf( "this export is format %d and this app reads 2 to %d" , manifest.Format , formatVersion )
	case manifest.SchemaVersion > db.LatestSchemaVersion():
		err = fmt.Errorf( "this export is at schema version %d and this build only knows %d -- it came from a newer version of this app; upgrade first" , manifest.SchemaVersion , db.LatestSchemaVersion() )
	}
	if err != nil { return }
	if _ , stat_err := os.Stat( filepath.Join( staging , databaseName ) ); stat_err != nil {
		err = errors.New( "this export has no app.db in it" )
	}
	return
}
