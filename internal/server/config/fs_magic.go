package config

const (
	nfsSuperMagic   int64 = 0x6969
	smbSuperMagic   int64 = 0x517b
	cifsMagicNumber int64 = 0xff534d42
	smb2MagicNumber int64 = 0xfe534d42
)

// isNetworkFSType reports whether a Linux statfs magic number represents NFS, SMB, or CIFS.
func isNetworkFSType(fsType int64) bool {
	switch fsType {
	case nfsSuperMagic, smbSuperMagic, cifsMagicNumber, smb2MagicNumber:
		return true
	default:
		return false
	}
}
