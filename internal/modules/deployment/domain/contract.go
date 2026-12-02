package domain

// ManagementHTTPSPort is reserved for the private management entry on hosts
// and inside edge containers. Public business HTTPS remains on host port 443.
const ManagementHTTPSPort = "8445"

// ConfigurationFormat separates images with a private management listener
// from older images that served the management virtual host on business TLS.
const ConfigurationFormat uint32 = 3

// RuntimeContract is compiled into the executable, available without config,
// secrets, storage or network initialization. The operator inspects exact images.
type RuntimeContract struct {
	ConfigurationFormat uint32 `json:"configuration_format"`
	RuntimeProtocol     uint32 `json:"runtime_protocol"`
	BootFormat          uint32 `json:"boot_format"`
	SchemaMin           int64  `json:"schema_min"`
	SchemaMax           int64  `json:"schema_max"`
	RoleMin             int64  `json:"role_min"`
	RoleMax             int64  `json:"role_max"`
}

func CurrentRuntimeContract() RuntimeContract {
	return RuntimeContract{ConfigurationFormat: ConfigurationFormat, RuntimeProtocol: 1, BootFormat: BootFormat, SchemaMin: 27, SchemaMax: 27, RoleMin: 6, RoleMax: 7}
}

func (c RuntimeContract) SupportsVersions(schema, roles int64) bool {
	return schema >= c.SchemaMin && schema <= c.SchemaMax && roles >= c.RoleMin && roles <= c.RoleMax
}
