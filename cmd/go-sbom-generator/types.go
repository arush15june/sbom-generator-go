package main

import (
	"time"
)

// CycloneDX SBOM structures
type CycloneDXSBOM struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber,omitempty"`
	Version      int          `json:"version,omitempty"`
	Metadata     *Metadata    `json:"metadata,omitempty"`
	Components   []Component  `json:"components,omitempty"`
	Services     []Service    `json:"services,omitempty"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
}

type Metadata struct {
	Timestamp   string     `json:"timestamp,omitempty"`
	Tools       *Tools     `json:"tools,omitempty"`
	Authors     []Author   `json:"authors,omitempty"`
	Component   *Component `json:"component,omitempty"`
	Supplier    *Supplier  `json:"supplier,omitempty"`
	Manufacture *Supplier  `json:"manufacture,omitempty"`
	Properties  []Property `json:"properties,omitempty"`
}

// Tools represents the tools used to create the BOM in CycloneDX 1.6+ format
type Tools struct {
	Components []Tool    `json:"components,omitempty"`
	Services   []Service `json:"services,omitempty"`
}

type Tool struct {
	Type         string        `json:"type,omitempty"`
	Vendor       string        `json:"vendor,omitempty"`
	Name         string        `json:"name,omitempty"`
	Version      string        `json:"version,omitempty"`
	Author       string        `json:"author,omitempty"`
	Hashes       []Hash        `json:"hashes,omitempty"`
	ExternalRefs []ExternalRef `json:"externalReferences,omitempty"`
}

type Author struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	Phone string `json:"phone,omitempty"`
}

type Supplier struct {
	Name    string   `json:"name,omitempty"`
	URL     []string `json:"url,omitempty"`
	Contact []Author `json:"contact,omitempty"`
}

type Component struct {
	Type         string          `json:"type,omitempty"`
	MimeType     string          `json:"mime-type,omitempty"`
	BOMRef       string          `json:"bom-ref,omitempty"`
	Supplier     *Supplier       `json:"supplier,omitempty"`
	Author       string          `json:"author,omitempty"`
	Publisher    string          `json:"publisher,omitempty"`
	Group        string          `json:"group,omitempty"`
	Name         string          `json:"name"`
	Version      string          `json:"version,omitempty"`
	Description  string          `json:"description,omitempty"`
	Scope        string          `json:"scope,omitempty"`
	Hashes       []Hash          `json:"hashes,omitempty"`
	Licenses     []LicenseChoice `json:"licenses,omitempty"`
	Copyright    string          `json:"copyright,omitempty"`
	CPE          string          `json:"cpe,omitempty"`
	PURL         string          `json:"purl,omitempty"`
	SWID         *SWID           `json:"swid,omitempty"`
	Pedigree     *Pedigree       `json:"pedigree,omitempty"`
	ExternalRefs []ExternalRef   `json:"externalReferences,omitempty"`
	Properties   []Property      `json:"properties,omitempty"`
	Components   []Component     `json:"components,omitempty"`
	Evidence     *Evidence       `json:"evidence,omitempty"`
	ReleaseNotes *ReleaseNotes   `json:"releaseNotes,omitempty"`
	// Enhanced fields for vulnerability data
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
}

type Service struct {
	BOMRef               string          `json:"bom-ref,omitempty"`
	Provider             *Supplier       `json:"provider,omitempty"`
	Group                string          `json:"group,omitempty"`
	Name                 string          `json:"name"`
	Version              string          `json:"version,omitempty"`
	Description          string          `json:"description,omitempty"`
	Endpoints            []string        `json:"endpoints,omitempty"`
	Authenticated        bool            `json:"authenticated,omitempty"`
	CrossesTrustBoundary bool            `json:"x-trust-boundary,omitempty"`
	Data                 []DataFlow      `json:"data,omitempty"`
	Licenses             []LicenseChoice `json:"licenses,omitempty"`
	ExternalRefs         []ExternalRef   `json:"externalReferences,omitempty"`
	Properties           []Property      `json:"properties,omitempty"`
	Services             []Service       `json:"services,omitempty"`
	ReleaseNotes         *ReleaseNotes   `json:"releaseNotes,omitempty"`
}

type Hash struct {
	Algorithm string `json:"alg"`
	Content   string `json:"content"`
}

type LicenseChoice struct {
	License    *License `json:"license,omitempty"`
	Expression string   `json:"expression,omitempty"`
}

type License struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
	Text string `json:"text,omitempty"`
	URL  string `json:"url,omitempty"`
}

type SWID struct {
	TagID      string `json:"tagId"`
	Name       string `json:"name"`
	Version    string `json:"version,omitempty"`
	TagVersion int    `json:"tagVersion,omitempty"`
	Patch      bool   `json:"patch,omitempty"`
	Text       string `json:"text,omitempty"`
	URL        string `json:"url,omitempty"`
}

type Pedigree struct {
	Ancestors   []Component `json:"ancestors,omitempty"`
	Descendants []Component `json:"descendants,omitempty"`
	Variants    []Component `json:"variants,omitempty"`
	Commits     []Commit    `json:"commits,omitempty"`
	Patches     []Patch     `json:"patches,omitempty"`
	Notes       string      `json:"notes,omitempty"`
}

type Commit struct {
	UID       string     `json:"uid,omitempty"`
	URL       string     `json:"url,omitempty"`
	Author    *Author    `json:"author,omitempty"`
	Committer *Author    `json:"committer,omitempty"`
	Message   string     `json:"message,omitempty"`
	Composed  *time.Time `json:"composed,omitempty"`
}

type Patch struct {
	Type     string  `json:"type"`
	Diff     *Diff   `json:"diff,omitempty"`
	Resolves []Issue `json:"resolves,omitempty"`
}

type Diff struct {
	Text string `json:"text,omitempty"`
	URL  string `json:"url,omitempty"`
}

type Issue struct {
	Type        string       `json:"type"`
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Source      *IssueSource `json:"source,omitempty"`
	References  []string     `json:"references,omitempty"`
}

type IssueSource struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type ExternalRef struct {
	Type    string `json:"type"`
	URL     string `json:"url"`
	Comment string `json:"comment,omitempty"`
	Hashes  []Hash `json:"hashes,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Evidence struct {
	Identity    []EvidenceIdentity   `json:"identity,omitempty"`
	Occurrences []EvidenceOccurrence `json:"occurrences,omitempty"`
}

type EvidenceIdentity struct {
	Field      string           `json:"field"`
	Confidence float64          `json:"confidence"`
	Methods    []EvidenceMethod `json:"methods,omitempty"`
}

type EvidenceMethod struct {
	Technique  string  `json:"technique"`
	Confidence float64 `json:"confidence"`
	Value      string  `json:"value,omitempty"`
}

type EvidenceOccurrence struct {
	BOMRef string `json:"bom-ref,omitempty"`
	Path   string `json:"path,omitempty"`
}

type DataFlow struct {
	Flow           string `json:"flow"`
	Classification string `json:"classification,omitempty"`
}

type ReleaseNotes struct {
	Type          string     `json:"type"`
	Title         string     `json:"title,omitempty"`
	FeaturedImage string     `json:"featuredImage,omitempty"`
	SocialImage   string     `json:"socialImage,omitempty"`
	Description   string     `json:"description,omitempty"`
	Timestamp     *time.Time `json:"timestamp,omitempty"`
	Aliases       []string   `json:"aliases,omitempty"`
	Tags          []string   `json:"tags,omitempty"`
	Resolves      []Issue    `json:"resolves,omitempty"`
	Notes         []Note     `json:"notes,omitempty"`
	Properties    []Property `json:"properties,omitempty"`
}

type Note struct {
	Locale string `json:"locale,omitempty"`
	Text   string `json:"text"`
}

type Dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// Vulnerability structures
type Vulnerability struct {
	ID          string                 `json:"id"`
	Source      string                 `json:"source"`
	Severity    string                 `json:"severity"`
	Description string                 `json:"description"`
	CVSS        string                 `json:"cvss,omitempty"`
	CWE         []string               `json:"cwe,omitempty"`
	References  []string               `json:"references,omitempty"`
	Published   *time.Time             `json:"published,omitempty"`
	Updated     *time.Time             `json:"updated,omitempty"`
	Credits     []VulnerabilityCredit  `json:"credits,omitempty"`
	Tools       []Tool                 `json:"tools,omitempty"`
	Analysis    *VulnerabilityAnalysis `json:"analysis,omitempty"`
	Affects     []Affect               `json:"affects,omitempty"`
	Properties  []Property             `json:"properties,omitempty"`
}

type VulnerabilityCredit struct {
	Name      string     `json:"name,omitempty"`
	Email     string     `json:"email,omitempty"`
	Phone     string     `json:"phone,omitempty"`
	URL       string     `json:"url,omitempty"`
	Type      string     `json:"type,omitempty"`
	Timestamp *time.Time `json:"timestamp,omitempty"`
}

type VulnerabilityAnalysis struct {
	State         string     `json:"state"`
	Justification string     `json:"justification,omitempty"`
	Response      []string   `json:"response,omitempty"`
	Detail        string     `json:"detail,omitempty"`
	FirstIssued   *time.Time `json:"firstIssued,omitempty"`
	LastUpdated   *time.Time `json:"lastUpdated,omitempty"`
}

type Affect struct {
	Ref      string          `json:"ref"`
	Versions []AffectVersion `json:"versions,omitempty"`
}

type AffectVersion struct {
	Version string `json:"version,omitempty"`
	Range   string `json:"range,omitempty"`
	Status  string `json:"status"`
}

// Grype output structures
type GrypeOutput struct {
	Matches    []GrypeMatch    `json:"matches"`
	Source     GrypeSource     `json:"source"`
	Distro     GrypeDistro     `json:"distro"`
	Descriptor GrypeDescriptor `json:"descriptor"`
}

type GrypeMatch struct {
	Vulnerability VulnerabilityInfo `json:"vulnerability"`
	RelatedVulns  []RelatedVuln     `json:"relatedVulnerabilities,omitempty"`
	MatchDetails  []MatchDetail     `json:"matchDetails"`
	Artifact      GrypeArtifact     `json:"artifact"`
}

type VulnerabilityInfo struct {
	ID          string         `json:"id"`
	DataSource  string         `json:"dataSource,omitempty"`
	Namespace   string         `json:"namespace,omitempty"`
	Severity    string         `json:"severity,omitempty"`
	URLs        []string       `json:"urls,omitempty"`
	Description string         `json:"description,omitempty"`
	CVSS        []CVSSInfo     `json:"cvss,omitempty"`
	Fix         FixInfo        `json:"fix,omitempty"`
	Advisories  []AdvisoryInfo `json:"advisories,omitempty"`
}

type CVSSInfo struct {
	Version string      `json:"version"`
	Vector  string      `json:"vector"`
	Metrics CVSSMetrics `json:"metrics"`
}

type CVSSMetrics struct {
	BaseScore           float64 `json:"baseScore"`
	ExploitabilityScore float64 `json:"exploitabilityScore,omitempty"`
	ImpactScore         float64 `json:"impactScore,omitempty"`
}

type FixInfo struct {
	Versions []string `json:"versions,omitempty"`
	State    string   `json:"state,omitempty"`
}

type AdvisoryInfo struct {
	ID   string `json:"id"`
	Link string `json:"link"`
}

type RelatedVuln struct {
	ID         string `json:"id"`
	DataSource string `json:"dataSource"`
	Namespace  string `json:"namespace"`
}

type MatchDetail struct {
	Type       string                 `json:"type"`
	Matcher    string                 `json:"matcher"`
	SearchedBy map[string]interface{} `json:"searchedBy,omitempty"`
	Found      map[string]interface{} `json:"found,omitempty"`
}

type GrypeArtifact struct {
	ID        string             `json:"id"`
	Name      string             `json:"name"`
	Version   string             `json:"version"`
	Type      string             `json:"type"`
	Locations []ArtifactLocation `json:"locations"`
	Language  string             `json:"language,omitempty"`
	Licenses  []string           `json:"licenses,omitempty"`
	CPEs      []string           `json:"cpes,omitempty"`
	PURL      string             `json:"purl,omitempty"`
	Upstreams []UpstreamPackage  `json:"upstreams,omitempty"`
	Metadata  interface{}        `json:"metadata,omitempty"`
}

type ArtifactLocation struct {
	Path         string            `json:"path"`
	LayerID      string            `json:"layerID,omitempty"`
	FileSystemID string            `json:"accessPath,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

type UpstreamPackage struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type GrypeSource struct {
	Type   string      `json:"type"`
	Target interface{} `json:"target"`
}

type GrypeDistro struct {
	Name    string   `json:"name,omitempty"`
	Version string   `json:"version,omitempty"`
	IDLike  []string `json:"idLike,omitempty"`
}

type GrypeDescriptor struct {
	Name                string      `json:"name"`
	Version             string      `json:"version"`
	Configuration       interface{} `json:"configuration,omitempty"`
	VulnerabilityDBInfo VulnDBInfo  `json:"db,omitempty"`
}

type VulnDBInfo struct {
	Built         *time.Time `json:"built,omitempty"`
	SchemaVersion int        `json:"schemaVersion,omitempty"`
	Location      string     `json:"location,omitempty"`
	Checksum      string     `json:"checksum,omitempty"`
}

// govulncheck output structures
type GovulncheckOutput struct {
	Context    string    `json:"@context"`
	ID         string    `json:"@id"`
	Author     string    `json:"author"`
	Timestamp  time.Time `json:"timestamp"`
	Version    string    `json:"version"`
	Tooling    string    `json:"tooling"`
	Statements []struct {
		Vulnerability struct {
			ID          string   `json:"@id"`
			Name        string   `json:"name"`
			Description string   `json:"description"`
			Aliases     []string `json:"aliases"`
		} `json:"vulnerability"`
		Products []struct {
			ID            string `json:"@id"`
			Subcomponents []struct {
				ID string `json:"@id"`
			} `json:"subcomponents"`
		} `json:"products"`
		Status string `json:"status"`
	} `json:"statements"`
}
