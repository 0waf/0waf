package nginxconf

import "github.com/0waf/0waf/internal/domain"

type preparedUpstream struct {
	name               string
	servers            []preparedUpstreamServer
	algorithm          string
	hashKey            string
	maxFails           int
	failTimeout        string
	protocol           string
	proxySSLServerName bool
	proxySSLVerify     bool
	proxySSLName       string
}

type preparedUpstreamServer struct {
	address string
	weight  int
}

func prepareUpstream(
	field string,
	name string,
	input UpstreamPool,
) (preparedUpstream, error) {
	settings, err := domain.NormalizeUpstreamSettings(field, domain.UpstreamSettings{
		Algorithm:          input.Algorithm,
		HashKey:            input.HashKey,
		HealthCheck:        input.HealthCheck,
		Protocol:           input.Protocol,
		ProxySSLServerName: input.ProxySSLServerName,
		ProxySSLVerify:     input.ProxySSLVerify,
		ProxySSLName:       input.ProxySSLName,
	})
	if err != nil {
		return preparedUpstream{}, err
	}
	servers, err := prepareUpstreamServers(field, input.Servers)
	if err != nil {
		return preparedUpstream{}, err
	}
	maxFails := 0
	failTimeout := ""
	if settings.HealthCheck != nil {
		maxFails = settings.HealthCheck.MaxFails
		failTimeout = settings.HealthCheck.FailTimeout
	}
	return preparedUpstream{
		name:               name,
		servers:            servers,
		algorithm:          settings.Algorithm,
		hashKey:            settings.HashKey,
		maxFails:           maxFails,
		failTimeout:        failTimeout,
		protocol:           settings.Protocol,
		proxySSLServerName: *settings.ProxySSLServerName,
		proxySSLVerify:     *settings.ProxySSLVerify,
		proxySSLName:       settings.ProxySSLName,
	}, nil
}

func prepareUpstreamServers(
	field string,
	input []UpstreamServer,
) ([]preparedUpstreamServer, error) {
	serverInputs := make([]domain.UpstreamServerSetting, len(input))
	for index, server := range input {
		serverInputs[index] = domain.UpstreamServerSetting{
			Address: server.Address,
			Weight:  server.Weight,
		}
	}
	servers, err := domain.NormalizeUpstreamServers(field, serverInputs, 0, false)
	if err != nil {
		return nil, err
	}
	out := make([]preparedUpstreamServer, len(servers))
	for index, server := range servers {
		out[index] = preparedUpstreamServer{
			address: server.Address,
			weight:  server.Weight,
		}
	}
	return out, nil
}
