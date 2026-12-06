// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 dw5 and the pgpbase contributors

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/keybase/client/go/kbfs/kbfscodec"
	"github.com/keybase/client/go/kbfs/kbfscrypto"
	"github.com/keybase/client/go/kbfs/kbfsmd"
	"github.com/keybase/client/go/kbfs/tlf"
	keybase1 "github.com/keybase/client/go/protocol/keybase1"
)

// mdFolderID returns the folder key for a PutMetadata. It decodes the real TLF
// ID out of the signed MD block (kbfsmd.DecodeRootMetadataSigned just
// deserializes — no signature verification) so PutMetadata coheres with
// GetMetadata, which is keyed by the real arg.FolderID. Blocks that don't
// deserialize (e.g. the smoke test's synthetic blocks) fall back to the
// block-hash key, preserving the prior behavior.
func (m *mdServer) mdFolderID(arg keybase1.PutMetadataArg) string {
	if len(arg.MdBlock.Block) > 0 {
		ver := kbfsmd.MetadataVer(arg.MdBlock.Version)
		rmds, err := kbfsmd.DecodeRootMetadataSigned(m.codec, tlf.ID{}, ver, kbfsmd.ImplicitTeamsVer, arg.MdBlock.Block)
		if err == nil && rmds != nil && rmds.MD != nil {
			if id := rmds.MD.TlfID(); id != (tlf.ID{}) {
				return id.String()
			}
		}
		log.Printf("md: mdFolderID could not decode TlfID (err=%v) — using hash key", err)
	}
	return folderIDFromArg(arg)
}

// mdServer implements the generated keybase1.MetadataInterface against an
// in-memory MDStore. Like the BlockServer, this is a v1 implementation:
// auth is stubbed and the merkle methods return canned roots. KBFS v1 folds the
// TLF crypt-key server into the metadata server, so the per-device key-half RPCs
// (putKeys/getKey/deleteKey) are backed by a real KeyHalfStore.
type mdServer struct {
	store  *MDStore
	keys   *KeyHalfStore
	codec  kbfscodec.Codec
	broker *MDBroker    // shared push broker; nil in unit tests / non-push contexts
	subID  int          // this connection's broker subscriber id (0 when broker is nil)
	auth   *authSession // per connection; nil in unit tests (auth accepted)
	acl    *folderACL   // per-folder access checks; nil without -api-url (none)
}

// callerUID is the connection's authenticated uid, "" before authentication.
func (m *mdServer) callerUID() keybase1.UID {
	if m.auth == nil {
		return ""
	}
	return m.auth.authenticatedUID()
}

// checkRead refuses a caller who may not read folderID (acl.go).
func (m *mdServer) checkRead(folderID string) error {
	if m.acl == nil {
		return nil
	}
	if err := m.acl.canRead(folderID, m.callerUID()); err != nil {
		log.Printf("md: %v", err)
		return kbfsmd.ServerErrorUnauthorized{Err: err}
	}
	return nil
}

// checkWrite refuses a caller who may not write folderID (acl.go).
func (m *mdServer) checkWrite(folderID string) error {
	if m.acl == nil {
		return nil
	}
	if err := m.acl.canWrite(folderID, m.callerUID()); err != nil {
		log.Printf("md: %v", err)
		return kbfsmd.ServerErrorWriteAccess{}
	}
	return nil
}

func newMDServer(s *MDStore, k *KeyHalfStore) *mdServer {
	return &mdServer{store: s, keys: k, codec: kbfscodec.NewMsgpack()}
}

// newMDServerWithBroker builds a per-connection mdServer wired to the shared
// MetadataUpdate push broker under the connection's subscriber id.
func newMDServerWithBroker(s *MDStore, k *KeyHalfStore, broker *MDBroker, subID int) *mdServer {
	return &mdServer{store: s, keys: k, codec: kbfscodec.NewMsgpack(), broker: broker, subID: subID}
}

// keyHalfIDHex computes the wire KeyHalfID for a posted KeyHalf and returns it
// hex-encoded — the same bytes the daemon later sends on getKey/deleteKey
// (mdserver_remote.go encodes the TLFCryptKeyServerHalfID via the codec). The
// id is HMAC(serverHalf, uid||deviceKID), computed here with the exact upstream
// kbfscrypto function so a put indexes under the id a subsequent get queries.
func (m *mdServer) keyHalfIDHex(kh keybase1.KeyHalf) (string, error) {
	var serverHalf kbfscrypto.TLFCryptKeyServerHalf
	if err := m.codec.Decode(kh.Key, &serverHalf); err != nil {
		return "", err
	}
	id, err := kbfscrypto.MakeTLFCryptKeyServerHalfID(
		kh.User, kbfscrypto.MakeCryptPublicKey(kh.DeviceKID), serverHalf)
	if err != nil {
		return "", err
	}
	idBytes, err := m.codec.Encode(id)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(idBytes), nil
}

// Auth.

func (m *mdServer) GetChallenge(_ context.Context) (keybase1.ChallengeInfo, error) {
	if m.auth == nil {
		return (&authSession{}).newChallenge()
	}
	return m.auth.newChallenge()
}

func (m *mdServer) Authenticate(_ context.Context, signature string) (int, error) {
	if m.auth == nil {
		log.Printf("md: Authenticate without auth session (test handler), accepting")
		return 1, nil
	}
	if err := m.auth.verify(signature); err != nil {
		return 0, err
	}
	return 1, nil // protocol version 1
}

// Metadata I/O.

func (m *mdServer) PutMetadata(_ context.Context, arg keybase1.PutMetadataArg) error {
	// Decode the real TLF ID from the signed MD block so put/get cohere on the
	// same key.
	folderID := m.mdFolderID(arg)
	rmds, decErr := kbfsmd.DecodeRootMetadataSigned(m.codec, tlf.ID{}, kbfsmd.MetadataVer(arg.MdBlock.Version), kbfsmd.ImplicitTeamsVer, arg.MdBlock.Block)
	if decErr == nil && (rmds == nil || rmds.MD == nil) {
		decErr = errors.New("empty MD")
	}
	// With checks on (-api-url) the MD must come from a writer (or be a
	// valid rekey), be validly signed by the session's device
	// (mdvalidate.go), and follow the head it is put on; see
	// MDServerMemory.Put upstream.
	check := func(*keybase1.MDBlock) error { return nil }
	if m.acl != nil {
		if decErr != nil {
			return kbfsmd.ServerErrorBadRequest{Reason: "undecodable MD: " + decErr.Error()}
		}
		var kid keybase1.KID
		if m.auth != nil {
			kid = m.auth.authenticatedKID()
		}
		err := m.acl.canPut(folderID, m.callerUID(), kid, rmds, arg.WriterKeyBundle, arg.ReaderKeyBundle)
		if err == nil {
			if verr := m.acl.validateSigned(folderID, m.callerUID(), kid, rmds, arg.WriterKeyBundle, arg.ReaderKeyBundle); verr != nil {
				err = errBadMD{verr.Error()}
			}
		}
		if err != nil {
			log.Printf("md: PutMetadata folder=%s refused: %v", folderID, err)
			var bad errBadMD
			if errors.As(err, &bad) {
				return kbfsmd.ServerErrorBadRequest{Reason: bad.reason}
			}
			return kbfsmd.ServerErrorWriteAccess{}
		}
		check = func(head *keybase1.MDBlock) error { return m.acl.checkSuccessor(head, rmds) }
	}
	// Unmerged MDs (a device's conflict branch) go to their branch, not the
	// merged history.
	bid, rev := "", int64(0)
	if decErr == nil {
		rev = int64(rmds.MD.RevisionNumber())
		if rmds.MD.MergedStatus() == kbfsmd.Unmerged {
			bid = rmds.MD.BID().String()
		}
	}
	merged, err := m.store.PutChecked(folderID, bid, m.deviceKey(), rev, arg.MdBlock, arg.WriterKeyBundle, arg.ReaderKeyBundle, check)
	if errors.Is(err, errNoBranchBase) {
		err = kbfsmd.ServerError{Err: err}
	}
	if err != nil {
		log.Printf("md: PutMetadata folder=%s branch=%q revision=%d refused: %v", folderID, bid, rev, err)
		return err
	}
	m.storeBundles(folderID, arg.WriterKeyBundle, arg.ReaderKeyBundle)
	if bid != "" {
		log.Printf("md: PutMetadata folder=%s branch=%s revision=%d (unmerged)", folderID, bid, rev)
		return nil
	}
	log.Printf("md: PutMetadata folder=%s revisions=%d (total folders=%d)",
		folderID, merged, m.store.FolderCount())
	// Push the new revision to every daemon registered for this folder.
	if m.broker != nil {
		m.broker.Broadcast(folderID, int64(merged))
	}
	return nil
}

// deviceKey names the connection's device for its branch records (upstream
// keys them by the device's crypt key; the session's signing KID is as
// unique per device).
func (m *mdServer) deviceKey() string {
	if m.auth == nil {
		return ""
	}
	return m.auth.authenticatedKID().String()
}

func (m *mdServer) GetMetadata(_ context.Context, arg keybase1.GetMetadataArg) (keybase1.MetadataResponse, error) {
	if arg.FolderID == "" && len(arg.FolderHandle) > 0 {
		if m.acl != nil {
			if err := m.acl.canReadHandle(arg.FolderHandle, m.callerUID()); err != nil {
				log.Printf("md: getMetadata by handle: %v", err)
				return keybase1.MetadataResponse{}, kbfsmd.ServerErrorUnauthorized{Err: err}
			}
		}
		id, err := m.store.FolderIDForHandle(arg.FolderHandle, func() (string, error) {
			if m.acl != nil && m.callerUID() == "" {
				// Only a signed-in reader may create a folder.
				return "", kbfsmd.ServerErrorUnauthorized{}
			}
			return newTLFIDForHandle(m.codec, arg.FolderHandle)
		})
		if err != nil {
			return keybase1.MetadataResponse{}, err
		}
		arg.FolderID = id
	}
	if err := m.checkRead(arg.FolderID); err != nil {
		return keybase1.MetadataResponse{}, err
	}
	if arg.Unmerged {
		// The device's own branch unless one is named (MDServerMemory
		// checkGetParamsRLocked); no branch, no MDs.
		bid := arg.BranchID
		if bid == "" || bid == kbfsmd.NullBranchID.String() {
			bid = m.store.DeviceBranch(arg.FolderID, m.deviceKey())
		}
		if bid == "" {
			return keybase1.MetadataResponse{FolderID: arg.FolderID}, nil
		}
		blocks := m.store.BranchRange(arg.FolderID, bid, arg.StartRevision, arg.StopRevision)
		return keybase1.MetadataResponse{FolderID: arg.FolderID, MdBlocks: blocks}, nil
	}
	blocks := m.store.Range(arg.FolderID, arg.StartRevision, arg.StopRevision)
	return keybase1.MetadataResponse{FolderID: arg.FolderID, MdBlocks: blocks}, nil
}

func (m *mdServer) GetMetadataByTimestamp(_ context.Context, arg keybase1.GetMetadataByTimestampArg) (keybase1.MDBlock, error) {
	if err := m.checkRead(arg.FolderID); err != nil {
		return keybase1.MDBlock{}, err
	}
	blocks := m.store.Range(arg.FolderID, 1, 0)
	if len(blocks) == 0 {
		return keybase1.MDBlock{}, nil
	}
	// Pick the latest block whose timestamp <= serverTime; fall back to latest.
	target := blocks[len(blocks)-1]
	for _, b := range blocks {
		if b.Timestamp > arg.ServerTime {
			break
		}
		target = b
	}
	return target, nil
}

// Subscriptions / branches.

func (m *mdServer) RegisterForUpdates(_ context.Context, arg keybase1.RegisterForUpdatesArg) error {
	if err := m.checkRead(arg.FolderID); err != nil {
		return err
	}
	// Subscribe this connection so a later PutMetadata for the folder pushes a
	// MetadataUpdate back over the same bidirectional RPC connection.
	if m.broker != nil {
		m.broker.Subscribe(m.subID, arg.FolderID)
	}
	log.Printf("md: RegisterForUpdates folder=%s currRev=%d", arg.FolderID, arg.CurrRevision)
	return nil
}

func (m *mdServer) PruneBranch(_ context.Context, arg keybase1.PruneBranchArg) error {
	if err := m.checkWrite(arg.FolderID); err != nil {
		return err
	}
	if arg.BranchID == "" || arg.BranchID == kbfsmd.NullBranchID.String() {
		return kbfsmd.ServerErrorBadRequest{Reason: "Invalid branch ID"}
	}
	// Like MDServerMemory.PruneBranch: forget the device's branch, keep its
	// history. Pruning a branch that is not the device's current one is
	// let through (upstream refuses it) so a daemon is never stuck.
	if !m.store.PruneDeviceBranch(arg.FolderID, m.deviceKey(), arg.BranchID) {
		log.Printf("md: PruneBranch folder=%s branch=%s: not this device's branch", arg.FolderID, arg.BranchID)
	}
	return nil
}

// Per-device keys (server-side key-half store).

// PutKeys stores each posted server half under its wire KeyHalfID so a later
// GetKey for the same (user, device, half) returns it. The half bytes are kept
// verbatim (already codec-encoded by the daemon) for byte-exact round trip.
func (m *mdServer) PutKeys(_ context.Context, arg keybase1.PutKeysArg) error {
	stored := 0
	for _, kh := range arg.KeyHalves {
		idHex, err := m.keyHalfIDHex(kh)
		if err != nil {
			log.Printf("md: PutKeys skipping a half (id compute: %v)", err)
			continue
		}
		m.keys.Put(idHex, kh.Key, kh.User.String(), kh.DeviceKID.String())
		stored++
	}
	log.Printf("md: PutKeys stored %d/%d half(s)", stored, len(arg.KeyHalves))
	return nil
}

// GetKey returns the stored server half for the requested KeyHalfID. If none is
// stored under that id it falls back to the historical no-op (nil, nil): the
// single-device devel KBFS path does not round-trip the key server, and that
// empty response is what kept the integration scenario green before this store
// existed — so an unknown id must not start erroring.
//
// A stored half is released only to its owner: the connection's authenticated
// uid must be the uid it was posted for, and the requested DeviceKID must be
// the device it was posted for. Halves restored from a snapshot written before
// owners were recorded carry no owner and are served as before.
func (m *mdServer) GetKey(_ context.Context, arg keybase1.GetKeyArg) ([]byte, error) {
	idHex := hex.EncodeToString(arg.KeyHalfID)
	half, uid, deviceKID, ok := m.keys.Get(idHex)
	if !ok {
		return nil, nil
	}
	if uid != "" {
		if m.auth != nil && m.auth.authenticatedUID().String() != uid {
			return nil, fmt.Errorf("md: getKey: key half belongs to another user")
		}
		if !keybase1.KIDFromString(arg.DeviceKID).Equal(keybase1.KIDFromString(deviceKID)) {
			return nil, fmt.Errorf("md: getKey: key half belongs to another device")
		}
	}
	return half, nil
}

// DeleteKey removes the stored half for the requested KeyHalfID (idempotent).
func (m *mdServer) DeleteKey(_ context.Context, arg keybase1.DeleteKeyArg) error {
	m.keys.Delete(hex.EncodeToString(arg.KeyHalfID))
	return nil
}

// Truncate-lock pair (KBFS uses this to coordinate history-truncating ops).

func (m *mdServer) TruncateLock(_ context.Context, folderID string) (bool, error) {
	if err := m.checkWrite(folderID); err != nil {
		return false, err
	}
	// Reuse the folder lock as a coarse stand-in; LockID 1 is "the truncate lock".
	return m.store.Lock(folderID, 1), nil
}

func (m *mdServer) TruncateUnlock(_ context.Context, folderID string) (bool, error) {
	if err := m.checkWrite(folderID); err != nil {
		return false, err
	}
	m.store.Unlock(folderID, 1)
	return true, nil
}

// Folder handles.

func (m *mdServer) GetFolderHandle(_ context.Context, arg keybase1.GetFolderHandleArg) ([]byte, error) {
	if err := m.checkRead(arg.FolderID); err != nil {
		return nil, err
	}
	h := m.store.Handle(arg.FolderID)
	if h == nil {
		// Emulator stub: synthesize a trivial handle if the caller hasn't set one.
		h = []byte("emulator-folder-handle:" + arg.FolderID)
		m.store.SetHandle(arg.FolderID, h)
	}
	return h, nil
}

func (m *mdServer) GetFoldersForRekey(_ context.Context, _ keybase1.KID) error {
	return nil
}

func (m *mdServer) GetLatestFolderHandle(_ context.Context, folderID string) ([]byte, error) {
	return m.GetFolderHandle(context.Background(), keybase1.GetFolderHandleArg{FolderID: folderID})
}

func (m *mdServer) GetKeyBundles(_ context.Context, arg keybase1.GetKeyBundlesArg) (keybase1.KeyBundleResponse, error) {
	if err := m.checkRead(arg.FolderID); err != nil {
		return keybase1.KeyBundleResponse{}, err
	}
	if arg.WriterBundleID == "" && arg.ReaderBundleID == "" {
		// No IDs (old callers/tests): the folder's latest bundles.
		return m.store.KeyBundle(arg.FolderID), nil
	}
	return m.store.BundlesByID(arg.FolderID, arg.WriterBundleID, arg.ReaderBundleID), nil
}

// storeBundles indexes the MDv3 key bundles posted with a revision by the
// same IDs the client computes, so getKeyBundles can return exact matches.
func (m *mdServer) storeBundles(folderID string, w, r keybase1.KeyBundle) {
	if w.Bundle != nil {
		var wkb kbfsmd.TLFWriterKeyBundleV3
		if err := m.codec.Decode(w.Bundle, &wkb); err == nil {
			if id, err := kbfsmd.MakeTLFWriterKeyBundleID(m.codec, wkb); err == nil {
				m.store.PutBundle(folderID, id.String(), w)
			}
		}
	}
	if r.Bundle != nil {
		var rkb kbfsmd.TLFReaderKeyBundleV3
		if err := m.codec.Decode(r.Bundle, &rkb); err == nil {
			if id, err := kbfsmd.MakeTLFReaderKeyBundleID(m.codec, rkb); err == nil {
				m.store.PutBundle(folderID, id.String(), r)
			}
		}
	}
}

// Liveness.

func (m *mdServer) Ping(_ context.Context) error { return nil }

func (m *mdServer) Ping2(_ context.Context) (keybase1.PingResponse, error) {
	return keybase1.PingResponse{Timestamp: keybase1.Time(time.Now().UnixMilli())}, nil
}

// Folder-level locks.

func (m *mdServer) Lock(_ context.Context, arg keybase1.LockArg) error {
	if err := m.checkWrite(arg.FolderID); err != nil {
		return err
	}
	if !m.store.Lock(arg.FolderID, arg.LockID) {
		// Real KBFS returns an MDServerErrorLockConflict here.
		log.Printf("md: Lock folder=%s contended", arg.FolderID)
	}
	return nil
}

func (m *mdServer) ReleaseLock(_ context.Context, arg keybase1.ReleaseLockArg) error {
	if err := m.checkWrite(arg.FolderID); err != nil {
		return err
	}
	m.store.Unlock(arg.FolderID, arg.LockID)
	return nil
}

func (m *mdServer) StartImplicitTeamMigration(_ context.Context, folderID string) error {
	if err := m.checkWrite(folderID); err != nil {
		return err
	}
	log.Printf("md: StartImplicitTeamMigration folder=%s (emulator: no-op)", folderID)
	return nil
}

// Merkle tree — stubbed to constant roots. Real KBFS serves these from a
// signed merkle tree maintained by the auditor service; the emulator just
// returns plausible-looking data.

var emulatorMerkleRoot = keybase1.MerkleRoot{
	Version: 1,
	Root:    []byte("emulator-merkle-root-placeholder"),
}

func (m *mdServer) GetMerkleRoot(_ context.Context, _ keybase1.GetMerkleRootArg) (keybase1.MerkleRoot, error) {
	return emulatorMerkleRoot, nil
}

func (m *mdServer) GetMerkleRootLatest(_ context.Context, _ keybase1.MerkleTreeID) (keybase1.MerkleRoot, error) {
	return emulatorMerkleRoot, nil
}

func (m *mdServer) GetMerkleRootSince(_ context.Context, _ keybase1.GetMerkleRootSinceArg) (keybase1.MerkleRoot, error) {
	return emulatorMerkleRoot, nil
}

func (m *mdServer) GetMerkleNode(_ context.Context, hash string) ([]byte, error) {
	return []byte("emulator-merkle-node:" + hash), nil
}

func (m *mdServer) FindNextMD(_ context.Context, arg keybase1.FindNextMDArg) (keybase1.FindNextMDResponse, error) {
	return keybase1.FindNextMDResponse{
		KbfsRoot:    emulatorMerkleRoot,
		MerkleNodes: nil,
		RootSeqno:   arg.Seqno,
	}, nil
}

// Test-only helpers — no-ops in the emulator.

func (m *mdServer) SetImplicitTeamModeForTest(_ context.Context, _ string) error { return nil }
func (m *mdServer) ForceMerkleBuildForTest(_ context.Context) error              { return nil }

// folderIDFromArg pulls the folder identity out of a PutMetadataArg. The AVDL
// doesn't put folderID directly on PutMetadataArg — upstream extracts it from
// the encoded MD block. For the emulator we use a deterministic placeholder
// derived from the MDBlock payload hash so a Put followed by a Get on the
// same payload-shape lands in the same folder bucket. Real KBFS validation
// would decode the block and verify TLF ID.
func folderIDFromArg(arg keybase1.PutMetadataArg) string {
	if len(arg.MdBlock.Block) == 0 {
		return "default"
	}
	// Hash-prefix the block bytes — keeps Put/Get coherent for the smoke test
	// without pulling in a crypto dep.
	h := uint32(0)
	for _, b := range arg.MdBlock.Block {
		h = h*31 + uint32(b)
	}
	return "folder-" + hex8(h)
}

func hex8(n uint32) string {
	const hex = "0123456789abcdef"
	b := make([]byte, 8)
	for i := 0; i < 8; i++ {
		b[7-i] = hex[n&0xf]
		n >>= 4
	}
	return string(b)
}

// newTLFIDForHandle mints a random TLF ID whose type byte matches the
// handle's (private / public / single-team), as tlf.MakeRandomID does on
// the real server.
func newTLFIDForHandle(codec kbfscodec.Codec, handle []byte) (string, error) {
	var h tlf.Handle
	if err := codec.Decode(handle, &h); err != nil {
		return "", fmt.Errorf("decode folder handle: %w", err)
	}
	id, err := tlf.MakeRandomID(h.Type())
	if err != nil {
		return "", err
	}
	log.Printf("md: new TLF %s (%s)", id, h.Type())
	return id.String(), nil
}
