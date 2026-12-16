package backup

import (
	tar "archive/tar"
	gzip "compress/gzip"
	json "encoding/json"
	io "io"
	os "os"
	filepath "path/filepath"

	config "ipb/server/config"
	encryption "ipb/server/encryption"
	instances "ipb/server/instances"
)

// An instance export (spec INST-37) is one instance on its own, as a
// .tar.gz:
//
//	manifest.json     as a backup's, with "instance" set and no instances list
//	instance.json     its registry row: name, status, limits, overrides
//	app.db            a consistent copy of its database
//	storage/          its files
//	instance.key      only when asked for: the instance's own root key
//
// Everything in it is sealed under the instance's root, which comes from
// this container's secret.key, so only this container reads it. With the key
// asked for, the file carries that root and nothing more: never secret.key,
// which would open every other instance too.

const (
	instanceRowName = "instance.json"
	instanceKeyName = "instance.key"
)

// ExportManifest is an instance export's manifest: a backup's, plus which
// instance it is.
type ExportManifest struct {
	Manifest
	Instance string `json:"instance"`
}

// ExportInstance writes instance iid to out. scratch is a directory it may
// make a temporary copy of the database in; the copy is gone when it
// returns. A purged or unknown instance is instances.ErrPurged or
// instances.ErrUnknown, before anything is written.
func ExportInstance( manager *instances.Manager , cfg *config.Config , iid string , include_key bool , scratch string , out io.Writer ) ( manifest ExportManifest , err error ) {
	instance , ok := manager.Get( iid )
	if ok == false {
		err = instances.ErrUnknown
		return
	}
	if instance.Status == instances.StatusPurged {
		err = instances.ErrPurged
		return
	}
	snapshot , err := os.MkdirTemp( scratch , ".export-*" )
	if err != nil { return }
	defer os.RemoveAll( snapshot )
	copied := filepath.Join( snapshot , databaseName )
	if err = manager.Snapshot( iid , copied ); err != nil { return }

	manifest = ExportManifest{
		Manifest: Manifest{
			Format:         formatVersion,
			App:            cfg.ProjectName,
			CreatedAt:      now().UTC(),
			EncryptAtRest:  cfg.EncryptAtRest,
			KeyFingerprint: encryption.KeyFingerprint( cfg.SecretKey ),
			ContainsKey:    include_key,
		},
		Instance: iid,
	}
	if store , release , acquire_err := manager.Acquire( iid ); acquire_err == nil {
		manifest.SchemaVersion , _ = store.SchemaVersion()
		release()
	}

	zipped , err := gzip.NewWriterLevel( out , gzip.BestSpeed )
	if err != nil { return }
	archive := tar.NewWriter( zipped )
	encoded , err := json.MarshalIndent( manifest , "" , "  " )
	if err != nil { return }
	if err = addBytes( archive , manifestName , encoded ); err != nil { return }
	row , err := json.MarshalIndent( instance , "" , "  " )
	if err != nil { return }
	if err = addBytes( archive , instanceRowName , row ); err != nil { return }
	if err = addFile( archive , databaseName , copied ); err != nil { return }
	if err = addStorage( archive , filepath.Join( instances.Dir( cfg.AppDir , iid ) , config.StorageDirName ) , storageName ); err != nil { return }
	if include_key {
		if err = addBytes( archive , instanceKeyName , []byte( instances.Root( cfg.SecretKey , iid ) + "\n" ) ); err != nil { return }
	}
	if err = archive.Close(); err != nil { return }
	err = zipped.Close()
	return
}
