package client

import (
	"errors"
	"fmt"
	"strings"

	"github.com/henriquebastos/terraform-provider-unifidrive/internal/drivecore"
)

// ValidateSharedDriveName applies the Drive web UI naming and path-safety
// rules implemented in internal/drivecore.
func ValidateSharedDriveName(name string) error {
	return drivecore.ValidateSharedDriveName(name)
}

func isSafeRenamePathSegment(name string) bool {
	return drivecore.IsSafeRenamePathSegment(name)
}

// PlanCreateSharedDrive checks that a shared drive can be created, without
// writing anything, using existing shared drives to discover storage pools.
// Prefer PlanCreateSharedDriveWithPools when storage inventory from
// GET /proxy/drive/api/v2/storage is available.
func PlanCreateSharedDrive(ds []Drive, name, pool string) (string, Drive, error) {
	return PlanCreateSharedDriveWithPools(ds, nil, name, pool)
}

// PlanCreateSharedDriveWithPools checks that a shared drive can be created,
// without writing anything, and returns the chosen storage pool and an optional
// legacy template drive.
func PlanCreateSharedDriveWithPools(ds []Drive, pools []StoragePool, name, pool string) (string, Drive, error) {
	chosen, tmpl, err := drivecore.PlanCreateSharedDriveWithPools(ds, pools, name, pool)
	if err == nil {
		return chosen, tmpl, nil
	}
	var v *drivecore.Violation
	if !errors.As(err, &v) {
		return "", Drive{}, err
	}
	switch v.Reason {
	case drivecore.ReasonNameCollision:
		return "", Drive{}, &Error{
			Kind:          KindConflict,
			Code:          "already_exists",
			Path:          "/shared",
			ConflictingID: v.ID,
			Message:       v.Message,
			Cause:         v,
		}
	case drivecore.ReasonPoolNotOperational:
		if v.ID != "" {
			return "", Drive{}, &Error{
				Kind:    KindPreconditionFailed,
				Code:    "pool_not_operational",
				Path:    "/shared",
				Message: fmt.Sprintf("storage pool %q is not operational (status %q): cannot create shared drive on a non-operational pool", sanitizeDiagIdent(v.ID), sanitizeDiagIdent(v.Status)),
				Cause:   v,
			}
		}
		sanitized := make([]string, len(v.IDs))
		for i, id := range v.IDs {
			sanitized[i] = sanitizeDiagIdent(id)
		}
		return "", Drive{}, fmt.Errorf("unifidrive: no operational storage pool found among [%s]: check pool health", strings.Join(sanitized, ", "))
	case drivecore.ReasonPoolAmbiguous:
		sanitized := make([]string, len(v.IDs))
		for i, id := range v.IDs {
			sanitized[i] = sanitizeDiagIdent(id)
		}
		msg := fmt.Sprintf("unifidrive: %d storage pools found (%s): specify a storage pool ID", len(sanitized), strings.Join(sanitized, ", "))
		if v.Status == "operational" {
			msg = fmt.Sprintf("unifidrive: %d operational storage pools found (%s): specify a storage pool ID", len(sanitized), strings.Join(sanitized, ", "))
		}
		return "", Drive{}, &drivecore.Violation{
			Reason:  drivecore.ReasonPoolAmbiguous,
			IDs:     sanitized,
			Status:  v.Status,
			Actual:  int64(len(sanitized)),
			Message: msg,
		}
	case drivecore.ReasonPoolUnknown:
		if pools != nil {
			return "", Drive{}, fmt.Errorf("unifidrive: storage pool %q not found in storage inventory: unknown pool", sanitizeDiagIdent(v.ID))
		}
		return "", Drive{}, fmt.Errorf("unifidrive: no shared drive on pool %q: unknown pool", sanitizeDiagIdent(v.ID))
	default:
		return "", Drive{}, err
	}
}

func validateQuotaGB(quotaGB int64, path string) error {
	if err := drivecore.ValidateQuotaGB(quotaGB); err != nil {
		return &Error{
			Kind:    KindUnsupported,
			Code:    "invalid_quota",
			Path:    path,
			Message: err.Error(),
			Cause:   err,
		}
	}
	return nil
}

func validateCreateOptions(opts CreateSharedDriveOptions) (security string, members []DriveMember, groups []DriveGroup, err error) {
	security, members, groups, err = drivecore.ValidateCreateOptions(opts)
	if err == nil {
		return security, members, groups, nil
	}
	return "", nil, nil, translateDriveCoreViolation(err, "/shared")
}

func translateDriveCoreViolation(err error, path string) error {
	var v *drivecore.Violation
	if !errors.As(err, &v) {
		return err
	}
	switch v.Reason {
	case drivecore.ReasonInvalidName, drivecore.ReasonReservedName:
		return v
	case drivecore.ReasonInvalidQuota:
		return &Error{Kind: KindUnsupported, Code: "invalid_quota", Path: path, Message: v.Message, Cause: v}
	case drivecore.ReasonInvalidMember:
		return &Error{Kind: KindUnsupported, Code: "invalid_member", Path: path, Message: v.Message, Cause: v}
	case drivecore.ReasonDuplicateMember:
		return &Error{Kind: KindConflict, Code: "duplicate_member", Path: path, Message: fmt.Sprintf("duplicate member id %q", sanitizeDiagIdent(v.ID)), Cause: v}
	case drivecore.ReasonInvalidGroup:
		return &Error{Kind: KindUnsupported, Code: "invalid_group", Path: path, Message: v.Message, Cause: v}
	case drivecore.ReasonDuplicateGroup:
		return &Error{Kind: KindConflict, Code: "duplicate_group", Path: path, Message: fmt.Sprintf("duplicate group id %q", sanitizeDiagIdent(v.ID)), Cause: v}
	case drivecore.ReasonInvalidRole:
		return &Error{Kind: KindUnsupported, Code: "invalid_role", Path: "/drives", Message: v.Message, Cause: v}
	case drivecore.ReasonMissingEncryptionPassword:
		return &Error{Kind: KindUnsupported, Code: "missing_encryption_password", Path: path, Message: v.Message, Cause: v}
	case drivecore.ReasonInvalidSecurity:
		return &Error{Kind: KindUnsupported, Code: "invalid_security", Path: path, Message: v.Message, Cause: v}
	default:
		return v
	}
}

func canonicalizeDriveMembers(in []DriveMember, path string) ([]DriveMember, error) {
	out, err := drivecore.CanonicalizeDriveMembers(in)
	if err != nil {
		return nil, translateDriveCoreViolation(err, path)
	}
	return out, nil
}

func canonicalizeDriveGroups(in []DriveGroup, path string) ([]DriveGroup, error) {
	out, err := drivecore.CanonicalizeDriveGroups(in)
	if err != nil {
		return nil, translateDriveCoreViolation(err, path)
	}
	return out, nil
}
