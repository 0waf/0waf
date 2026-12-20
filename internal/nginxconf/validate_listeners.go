package nginxconf

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/0waf/0waf/internal/domain"
)

type preparedListener struct {
	id          string
	bindAddress string
	port        int
	protocol    string
	http2       bool
}

type listenerAddress struct {
	address string
	port    int
}

func prepareListeners(
	input []Listener,
) ([]preparedListener, map[string]preparedListener, error) {
	out := make([]preparedListener, 0, len(input))
	byID := make(map[string]preparedListener, len(input))
	byAddress := make(map[listenerAddress]preparedListener, len(input))

	for i, listener := range input {
		field := fmt.Sprintf("listeners[%d]", i)
		if err := validateIdentifier(field+".id", listener.ID); err != nil {
			return nil, nil, err
		}
		if _, exists := byID[listener.ID]; exists {
			return nil, nil, fmt.Errorf(
				"%s.id: duplicate listener id %q",
				field,
				listener.ID,
			)
		}

		binding, err := domain.NormalizeListenerBinding(field, domain.ListenerBinding{
			BindAddress: listener.BindAddress,
			Port:        listener.Port,
			Protocol:    listener.Protocol,
			HTTP2:       listener.HTTP2,
		})
		if err != nil {
			return nil, nil, err
		}
		bindAddress := binding.BindAddress

		prepared := preparedListener{
			id:          listener.ID,
			bindAddress: bindAddress,
			port:        binding.Port,
			protocol:    binding.Protocol,
			http2:       binding.HTTP2,
		}
		addressKey := listenerAddress{
			address: bindAddress,
			port:    listener.Port,
		}
		if previous, exists := byAddress[addressKey]; exists {
			address := domain.FormatListenAddress(bindAddress, listener.Port)
			if previous.protocol != listener.Protocol {
				return nil, nil, fmt.Errorf(
					"listeners %q and %q: HTTP and HTTPS cannot share %s",
					previous.id,
					listener.ID,
					address,
				)
			}
			return nil, nil, fmt.Errorf(
				"listeners %q and %q: duplicate listen address %s",
				previous.id,
				listener.ID,
				address,
			)
		}
		for _, previous := range out {
			if previous.port != prepared.port ||
				!listenAddressesConflict(previous.bindAddress, prepared.bindAddress) {
				continue
			}
			address := domain.FormatListenAddress(prepared.bindAddress, prepared.port)
			if previous.protocol != prepared.protocol {
				return nil, nil, fmt.Errorf(
					"listeners %q and %q: HTTP and HTTPS cannot share %s",
					previous.id,
					prepared.id,
					address,
				)
			}
			return nil, nil, fmt.Errorf(
				"listeners %q and %q: listen address %s conflicts with %s",
				previous.id,
				prepared.id,
				address,
				domain.FormatListenAddress(previous.bindAddress, previous.port),
			)
		}

		byAddress[addressKey] = prepared
		byID[listener.ID] = prepared
		out = append(out, prepared)
	}

	slices.SortFunc(out, func(a, b preparedListener) int {
		if order := strings.Compare(a.protocol, b.protocol); order != 0 {
			return order
		}
		if order := strings.Compare(a.bindAddress, b.bindAddress); order != 0 {
			return order
		}
		if order := cmp.Compare(a.port, b.port); order != 0 {
			return order
		}
		return strings.Compare(a.id, b.id)
	})
	return out, byID, nil
}
