package client

import "github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"

const (
	siBytesPerGB int64 = drivecore.SIBytesPerGB

	SecurityNone       = drivecore.SecurityNone
	SecurityEncryption = drivecore.SecurityEncryption

	batchOperationPath = "/systems/storage/shared/batch-operation"
)

// Domain types re-exported from internal/drivecore as aliases so client
// callers and tests share a single source of truth without conversion copies.
type (
	DriveMember              = drivecore.DriveMember
	DriveGroup               = drivecore.DriveGroup
	DriveACLInfo             = drivecore.DriveACLInfo
	SnapshotSchedule         = drivecore.SnapshotSchedule
	DriveSnapshotSummary     = drivecore.DriveSnapshotSummary
	Protections              = drivecore.Protections
	Drive                    = drivecore.Drive
	CreateSharedDriveOptions = drivecore.CreateSharedDriveOptions
)

// UpdateSharedDriveOptions configures guarded Drive 4.6.4 shared drive updates
// via PATCH /proxy/drive/api/v1/shared/<current.Name>. Only non-nil changed
// fields are sent. Implicit encryption transitions are not supported.
type UpdateSharedDriveOptions struct {
	Name                *string
	QuotaGB             *int64
	AllowBelowUsage     bool
	SambaRecycleEnabled *bool
	ExpectedDigest      string
}
