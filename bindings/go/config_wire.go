package phantom

type wireConfig struct {
	Profile                string                  `json:"profile"`
	ProfileSettings        *uint64                 `json:"profile_settings,omitempty"`
	Protocol               string                  `json:"protocol"`
	Context                string                  `json:"context,omitempty"`
	ProxyFromEnvironment   bool                    `json:"proxy_from_environment,omitempty"`
	Proxy                  string                  `json:"proxy,omitempty"`
	ProxyProtocol          ProxyProtocol           `json:"proxy_protocol,omitempty"`
	ConnectUDP             *ConnectUDPProxy        `json:"connect_udp,omitempty"`
	Cookies                bool                    `json:"cookies"`
	BaseURL                string                  `json:"base_url,omitempty"`
	Credentials            *ProxyCredentials       `json:"proxy_credentials,omitempty"`
	DigestCredentials      *ProxyDigestCredentials `json:"proxy_digest_credentials,omitempty"`
	ConnectHeaders         []ConnectHeader         `json:"connect_headers,omitempty"`
	ConnectStrategy        ConnectStrategy         `json:"connect_strategy,omitempty"`
	ProxyClientCertificate uint64                  `json:"proxy_client_certificate,omitempty"`
	Roots                  [][]uint16              `json:"additional_roots_der"`
	ProxyRoots             [][]uint16              `json:"proxy_additional_roots_der"`
	ServerPins             [][32]byte              `json:"server_spki_pins,omitempty"`
	ProxyPins              [][32]byte              `json:"proxy_server_spki_pins,omitempty"`
	Certificate            *uint64                 `json:"client_certificate,omitempty"`
	CertificateOrigins     []wireCertificateOrigin `json:"client_certificates_for,omitempty"`
	Timeouts               wireTimeouts            `json:"timeouts"`
	RedirectPolicy         RedirectPolicy          `json:"redirect_policy"`
	RetryPolicy            wireRetryPolicy         `json:"retry_policy"`
	Network                *wireNetworkOptions     `json:"network,omitempty"`
	Pool                   *wirePoolOptions        `json:"pool,omitempty"`
	TCPConnector           uint64                  `json:"tcp_connector,omitempty"`

	proxyCapabilities proxyCapabilities
}

func configWire(config Config) (*wireConfig, error) {
	proxyRoute, err := prepareProxyRoute(proxyRouteInput{
		proxy: explicitProxy(config.Proxy), protocol: config.ProxyProtocol,
		basic: config.ProxyCredentials, digest: config.ProxyDigestCredentials,
		headers: config.ConnectHeaders, strategy: config.ConnectStrategy,
		certificate: config.ProxyClientCertificate, connectUDP: config.ConnectUDP,
	}, maxRequestText)
	if err != nil {
		return nil, err
	}
	pool, err := poolWire(config.Pool)
	if err != nil {
		return nil, err
	}
	size, err := networkInputSize(config.Network)
	if err != nil {
		return nil, err
	}
	if (config.Profile == "") == (config.ProfileSettings == nil) {
		return nil, &Error{Kind: "invalid_profile_selection"}
	}
	var profileID *uint64
	if config.ProfileSettings != nil {
		id := config.ProfileSettings.id.Load()
		if id == 0 {
			return nil, &Error{Kind: "profile_closed"}
		}
		profileID = &id
	}
	certificate, certificateOrigins, err := certificatesWire(config)
	if err != nil {
		return nil, err
	}
	timeouts, err := timeoutsWire(config.Timeouts, config.Timeout)
	if err != nil {
		return nil, err
	}
	redirects, err := redirectPolicyWire(config.RedirectPolicy)
	if err != nil {
		return nil, err
	}
	retries, err := retryPolicyWire(config.RetryPolicy)
	if err != nil {
		return nil, err
	}
	if config.ServerSPKIPins != nil && (len(config.ServerSPKIPins) == 0 || len(config.ServerSPKIPins) > 32) {
		return nil, &Error{Kind: "invalid_server_spki_pins"}
	}
	if config.ProxyServerSPKIPins != nil && (len(config.ProxyServerSPKIPins) == 0 || len(config.ProxyServerSPKIPins) > 32) {
		return nil, &Error{Kind: "invalid_proxy_server_spki_pins"}
	}
	if proxyRoute.headerBytes > maxRequestText-size {
		return nil, &Error{Kind: "input_limit"}
	}
	size += proxyRoute.headerBytes
	// Bound inputs before expanding DER bytes into JSON arrays.
	values := []string{config.Profile, config.Protocol, config.Context, config.Proxy, config.BaseURL}
	for _, mapping := range config.ClientCertificatesFor {
		values = append(values, mapping.Origin)
	}
	if config.ProxyCredentials != nil {
		values = append(values, config.ProxyCredentials.Username, config.ProxyCredentials.Password)
	}
	if config.ProxyDigestCredentials != nil {
		values = append(values, config.ProxyDigestCredentials.Username, config.ProxyDigestCredentials.Password)
	}
	if config.ConnectStrategy != ConnectSequential {
		values = append(values, string(config.ConnectStrategy))
	}
	values = connectUDPCommandValues(values, config.ConnectUDP)
	for _, value := range values {
		if len(value) > 64*1024-size {
			return nil, &Error{Kind: "input_limit"}
		}
		size += len(value)
	}
	roots := func(input [][]byte) ([][]uint16, error) {
		if len(input) > 256 {
			return nil, &Error{Kind: "input_limit"}
		}
		result := make([][]uint16, 0, len(input))
		for _, certificate := range input {
			if len(certificate) > 64*1024-size {
				return nil, &Error{Kind: "input_limit"}
			}
			size += len(certificate)
			bytes := make([]uint16, len(certificate))
			for index, value := range certificate {
				bytes[index] = uint16(value)
			}
			result = append(result, bytes)
		}
		return result, nil
	}
	originRoots, err := roots(config.AdditionalRootsDER)
	if err != nil {
		return nil, err
	}
	proxyRoots, err := roots(config.ProxyAdditionalRootsDER)
	if err != nil {
		return nil, err
	}
	capabilities := proxyRoute.capabilities
	if config.ProxyFromEnvironment {
		capabilities |= proxyEnvironmentCapability
	}
	return &wireConfig{
		Profile:                config.Profile,
		ProfileSettings:        profileID,
		Protocol:               config.Protocol,
		Context:                config.Context,
		ProxyFromEnvironment:   config.ProxyFromEnvironment,
		Proxy:                  config.Proxy,
		ProxyProtocol:          config.ProxyProtocol,
		ConnectUDP:             config.ConnectUDP,
		Cookies:                !config.DisableCookies,
		BaseURL:                config.BaseURL,
		Credentials:            config.ProxyCredentials,
		DigestCredentials:      config.ProxyDigestCredentials,
		ConnectHeaders:         config.ConnectHeaders,
		ConnectStrategy:        config.ConnectStrategy,
		ProxyClientCertificate: proxyRoute.certificateID,
		proxyCapabilities:      capabilities,
		Roots:                  originRoots,
		ProxyRoots:             proxyRoots,
		ServerPins:             config.ServerSPKIPins,
		ProxyPins:              config.ProxyServerSPKIPins,
		Certificate:            certificate,
		CertificateOrigins:     certificateOrigins,
		Timeouts:               timeouts,
		RedirectPolicy:         redirects,
		RetryPolicy:            retries,
		Pool:                   pool,
	}, nil
}
