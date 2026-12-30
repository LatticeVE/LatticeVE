package authn

import "time"

const (
	// External issuers are HTTPS URLs and cannot claim this identity namespace.
	LocalAdminIssuer  = "urn:latticeve:local"
	LocalAdminSubject = "installation-admin"

	LocalAccessCodeBytes = 32
	LocalAccessCodeTTL   = 10 * time.Minute
)

type LocalAccessPurpose string

const (
	LocalAccessSetup LocalAccessPurpose = "setup"
	LocalAccessLogin LocalAccessPurpose = "login"
)

type LocalAccessStatus struct {
	SetupRequired             bool   `json:"setup_required"`
	LocalSignIn               bool   `json:"local_sign_in"`
	LocalPasswordEnabled      bool   `json:"local_password_enabled"`
	LocalAdminPasswordEnabled bool   `json:"local_admin_password_enabled"`
	Version                   string `json:"version,omitempty"`
}
