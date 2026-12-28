package controller

import (
	"context"
	"errors"
	"time"

	"github.com/latticeve/latticeve/internal/catalog"
	"github.com/latticeve/latticeve/internal/hostagent"
)

type HostEnrollmentRepository interface {
	CreateHostAndEnrollment(context.Context, catalog.HostSpec) (catalog.Host, string, string, error)
	RegisterRenewedHostCertificate(context.Context, string, []byte, []byte, string, time.Time) error
	IssueHostEnrollment(context.Context, string, string) (string, error)
	EnrollmentHost(context.Context, string) (string, error)
	ConsumeHostEnrollment(context.Context, string, string, []byte, string, time.Time) error
	RecordHostHeartbeat(context.Context, string, []byte, catalog.HostHeartbeat) (catalog.Host, error)
}

type AssignedVMProvider interface {
	ListHostAssignedVMIDs(context.Context, string) ([]string, error)
}

type FailoverDelayProvider interface {
	FailoverDelay() time.Duration
}

type HostEnrollment interface {
	Register(context.Context, catalog.HostSpec) (catalog.Host, string, string, error)
	Renew(context.Context, string, []byte, []byte) ([]byte, error)
	Issue(context.Context, string, string) (string, error)
	Redeem(context.Context, string, []byte) ([]byte, error)
	Heartbeat(context.Context, string, []byte, catalog.HostHeartbeat) (catalog.Host, error)
}

type HostEnrollmentService struct {
	repository HostEnrollmentRepository
	ca         *hostagent.CertificateAuthority
}

func NewHostEnrollmentService(repository HostEnrollmentRepository, ca *hostagent.CertificateAuthority) (*HostEnrollmentService, error) {
	if repository == nil || ca == nil {
		return nil, errors.New("host enrollment requires repository and certificate authority")
	}
	return &HostEnrollmentService{repository: repository, ca: ca}, nil
}

func (s *HostEnrollmentService) Issue(ctx context.Context, zoneID, hostID string) (string, error) {
	return s.repository.IssueHostEnrollment(ctx, zoneID, hostID)
}

func (s *HostEnrollmentService) Register(ctx context.Context, spec catalog.HostSpec) (catalog.Host, string, string, error) {
	return s.repository.CreateHostAndEnrollment(ctx, spec)
}

func (s *HostEnrollmentService) Renew(ctx context.Context, hostID string, fingerprint, csr []byte) ([]byte, error) {
	issued, err := s.ca.Issue(hostID, csr)
	if err != nil {
		return nil, catalog.ErrInvalidSpecification
	}
	if err := s.repository.RegisterRenewedHostCertificate(ctx, hostID, fingerprint, issued.Fingerprint[:], issued.Serial, issued.NotAfter); err != nil {
		return nil, err
	}
	return issued.PEM, nil
}

func (s *HostEnrollmentService) Redeem(ctx context.Context, token string, csr []byte) ([]byte, error) {
	hostID, err := s.repository.EnrollmentHost(ctx, token)
	if err != nil {
		return nil, err
	}
	issued, err := s.ca.Issue(hostID, csr)
	if err != nil {
		return nil, catalog.ErrInvalidSpecification
	}
	if err := s.repository.ConsumeHostEnrollment(ctx, token, hostID, issued.Fingerprint[:], issued.Serial, issued.NotAfter); err != nil {
		return nil, err
	}
	return issued.PEM, nil
}

func (s *HostEnrollmentService) Heartbeat(ctx context.Context, hostID string, fingerprint []byte, heartbeat catalog.HostHeartbeat) (catalog.Host, error) {
	return s.repository.RecordHostHeartbeat(ctx, hostID, fingerprint, heartbeat)
}

func (s *HostEnrollmentService) AgentCAPEM() string {
	if s == nil || s.ca == nil {
		return ""
	}
	return string(s.ca.CertificatePEM())
}

func (s *HostEnrollmentService) ListHostAssignedVMIDs(ctx context.Context, hostID string) ([]string, error) {
	if provider, ok := s.repository.(AssignedVMProvider); ok {
		return provider.ListHostAssignedVMIDs(ctx, hostID)
	}
	return nil, nil
}

func (s *HostEnrollmentService) FailoverDelay() time.Duration {
	if provider, ok := s.repository.(FailoverDelayProvider); ok {
		return provider.FailoverDelay()
	}
	return 90 * time.Second
}
