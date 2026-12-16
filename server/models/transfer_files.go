package models

import (
	tar "archive/tar"
	json "encoding/json"
	errors "errors"
	fmt "fmt"
	io "io"
	log "log"
	os "os"
	time "time"

	db "ipb/server/db"
	encryption "ipb/server/encryption"
)

// The files part of a move to another instance (transfer.go, spec FILE-33).
//
// Out: each of the account's ready, not deleted files is opened piece by
// piece and its plain bytes go into the bundle as files/<file id>, ahead of
// every part's records; a piece that does not open fails the export rather
// than sending something else. A file whose bytes are missing is left out,
// and its record still goes, so the import skips it and says so. The part's
// lines are the file records without their key, which opens nothing
// anywhere else.
//
// In: each files/ entry is sealed as it arrives under a new id and a new
// file key into uploads/<new id>, before the transaction opens. The record
// that names it then becomes a new file of the account's, keeping name,
// type, size and created_at; after the commit its bytes move into
// storage/files/. An import that is not kept leaves no bytes, and a crash
// leaves only strays, which SweepFiles removes. The account's quota does not
// apply, as for a copy; the instance's storage_bytes does.

// filesBytes is the files part's transferBytes.
type filesBytes struct{}

// filesOf is user's ready, not deleted files, in the order the bucket keeps
// them.
func filesOf( tx *db.Tx , user *User ) ( files []*File , err error ) {
	files = []*File{}
	err = tx.ForEach( db.BucketFiles , func() any { return &File{} } , func( _ []byte , item any ) bool {
		if file := item.( *File ); file.UserID == user.ID && file.State == FileReady && file.Deleted() == false { files = append( files , file ) }
		return true
	} )
	return
}

func ( filesBytes ) export( tx *db.Tx , user *User , archive *tar.Writer , when time.Time ) ( err error ) {
	files , err := filesOf( tx , user )
	if err != nil { return }
	for _ , file := range files {
		reader , open_err := OpenFile( tx.Store() , file )
		if errors.Is( open_err , ErrFileMissing ) {
			log.Printf( "[files] export: file %s has a record but not the right data on disk; it is left out" , file.ID )
			continue
		}
		if open_err != nil {
			err = open_err
			return
		}
		err = writeTransferEntry( archive , "files/" + file.ID , file.Size , when )
		if err == nil { _ , err = io.Copy( archive , reader ) }
		reader.Close()
		if err != nil {
			err = fmt.Errorf( "exporting file %s: %w" , file.ID , err )
			return
		}
	}
	return
}

// stage seals one files/ entry into uploads/ under a new id and key, or on a
// dry run reads it and writes nothing. A failure reading the bundle is the
// bundle's refusal; one writing the disk is ours.
func ( filesBytes ) stage( state *transferImport , id string , size int64 , plain io.Reader ) ( err error ) {
	if state.options.Room >= 0 && state.used + size > state.options.Room {
		err = &Refusal{ Status: 413 , Code: "instance_quota" , Message: "this instance has no room left for that account's files" }
		return
	}
	state.used += size
	staged := &stagedFile{ id: encryption.GenerateURLToken( 12 ) , size: size }
	state.staged[ id ] = staged
	state.order = append( state.order , id )
	tracked := &trackedReader{ source: plain }
	if state.options.DryRun {
		if _ , err = io.Copy( io.Discard , tracked ); err != nil { err = state.fail( err ) }
		return
	}
	staged.key , err = encryption.ChaChaEncryptString( encryption.SubKey( state.store.Root() , encryption.PurposeFiles ) , encryption.GenerateKeyHex() )
	if err != nil { return }
	staged.written = true
	target := &File{ ID: staged.id , Size: size , Chunks: fileChunkCount( size ) , Key: staged.key }
	if err = stageSealed( state.store , target , tracked ); err != nil && tracked.err != nil { err = state.fail( tracked.err ) }
	return
}

// trackedReader keeps the error its source gave, so a failure staging a
// file can be told apart: the bundle's, or the disk's.
type trackedReader struct {
	source io.Reader
	err    error
}

func ( tracked *trackedReader ) Read( into []byte ) ( count int , err error ) {
	count , err = tracked.source.Read( into )
	if err != nil && errors.Is( err , io.EOF ) == false { tracked.err = err }
	if errors.Is( err , io.EOF ) && count == 0 { tracked.err = io.ErrUnexpectedEOF }
	return
}

// unstage removes every staged file: the import was not kept.
func ( state *transferImport ) unstage() {
	for _ , source := range state.order {
		if staged := state.staged[ source ]; staged.written { removeFileData( state.store , staged.id ) }
	}
}

// keep moves each imported file into place, after the commit, and removes
// the staged bytes no record kept (a clash under skip). A move that fails
// leaves the record without its bytes, as a lost upload would, and is said
// in the log: the records are kept either way.
func ( state *transferImport ) keep() {
	for _ , source := range state.order {
		staged := state.staged[ source ]
		if staged.written == false { continue }
		if staged.kept == false {
			removeFileData( state.store , staged.id )
			continue
		}
		if err := os.Rename( uploadPath( state.store , staged.id ) , finishedPath( state.store , staged.id ) ); err != nil {
			log.Printf( "[files] import: file %s could not be moved into place: %v" , staged.id , err )
		}
	}
}

// exportFiles is the files part's records: each file as kept, without its
// key.
func exportFiles( tx *db.Tx , user *User , out *PartWriter ) ( err error ) {
	files , err := filesOf( tx , user )
	if err != nil { return }
	for _ , file := range files {
		encoded , encode_err := json.Marshal( file )
		if encode_err != nil {
			err = encode_err
			return
		}
		record := map[ string ]json.RawMessage{}
		if err = json.Unmarshal( encoded , &record ); err != nil { return }
		delete( record , "key" )
		if err = out.Write( record ); err != nil { return }
	}
	return
}

// transferFileRecord is what an import reads of a file record.
type transferFileRecord struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}

// importFiles makes a new file of user's for each record whose bytes were
// staged; one whose bytes the bundle does not hold is skipped and counted,
// as a copy skips missing bytes. Names follow the clash rule as in a copy.
func importFiles( tx *db.Tx , user *User , in *PartReader , ids *IDMap , options CopyOptions ) ( report PartReport , err error ) {
	state := options.transfer
	if state == nil {
		err = errors.New( "the files part imports only inside an import" )
		return
	}
	existing := map[ string ]bool{}
	mine , err := filesOf( tx , user )
	if err != nil { return }
	for _ , file := range mine { existing[ nameKey( file.Name ) ] = true }
	taken := map[ string ]bool{}
	for name := range existing { taken[ name ] = true }
	record := &transferFileRecord{}
	for in.Next( record ) {
		staged := state.staged[ record.ID ]
		if staged == nil {
			report.Skipped++
			continue
		}
		clean := CleanFileName( record.Name )
		switch {
		case staged.claimed:
			err = BadBundle( fmt.Sprintf( "two file records name files/%s" , record.ID ) )
		case staged.size != record.Size:
			err = BadBundle( fmt.Sprintf( "files/%s is %d bytes and its record says %d" , record.ID , staged.size , record.Size ) )
		case clean == "" || len( clean ) > fileNameMax || len( record.Type ) > fileTypeMax:
			err = BadBundle( fmt.Sprintf( "the record of files/%s has a bad name or type" , record.ID ) )
		}
		if err != nil { return }
		staged.claimed = true
		name , skip := fileCopyName( clean , existing , taken , options , &report )
		if skip { continue }
		taken[ nameKey( name ) ] = true
		now := time.Now().UTC()
		created := record.CreatedAt
		if created.IsZero() { created = now }
		chunks := fileChunkCount( record.Size )
		made := &File{
			ID:        staged.id,
			UserID:    user.ID,
			Name:      name,
			Type:      record.Type,
			Size:      record.Size,
			Chunks:    chunks,
			Received:  chunks,
			State:     FileReady,
			Key:       staged.key,
			CreatedAt: created,
			UpdatedAt: now,
		}
		if err = tx.Put( db.BucketFiles , []byte( made.ID ) , made ); err != nil { return }
		staged.kept = true
		ids.Set( "files" , record.ID , made.ID )
		report.Copied++
	}
	return
}

// leftFiles removes user's files when the account moved away (AUTH-89):
// every record of theirs, in the delete's transaction, and once it has
// committed their bytes, so a rollback leaves both.
func leftFiles( tx *db.Tx , user *User ) ( err error ) {
	gone := []string{}
	_ , err = tx.DeleteWhere( db.BucketFiles , func() any { return &File{} } , func( key []byte , item any ) ( match bool ) {
		match = item.( *File ).UserID == user.ID
		if match { gone = append( gone , string( key ) ) }
		return
	} )
	if err != nil { return }
	store := tx.Store()
	tx.OnCommit( func() {
		for _ , file_id := range gone {
			if remove_err := removeFileData( store , file_id ); remove_err != nil { log.Printf( "[files] the bytes of %s, whose account moved away: %v" , file_id , remove_err ) }
		}
	} )
	return
}
