package nginxconf

import "strings"

// The helpers below derive a combined http body from the production split
// output so package tests do not maintain a second rendering pipeline.
func renderHTTPBody(spec Spec) ([]byte, error) {
	return renderHTTPBodyWithOptions(spec, RenderOptions{})
}

func renderHTTPBodyWithOptions(
	spec Spec,
	options RenderOptions,
) ([]byte, error) {
	rendered, err := renderFilesWithOptions(spec, options)
	if err != nil {
		return nil, err
	}
	var builder strings.Builder
	builder.Write(rendered.Active)
	for _, site := range rendered.Sites {
		builder.Write(site.Body)
	}
	return []byte(builder.String()), nil
}

func render(spec Spec) ([]byte, error) {
	return renderWithOptions(spec, RenderOptions{})
}

func renderWithOptions(spec Spec, options RenderOptions) ([]byte, error) {
	maxBytes := effectiveMaxConfigBytes(options)
	body, err := renderHTTPBodyWithOptions(spec, options)
	if err != nil {
		return nil, err
	}
	var builder strings.Builder
	builder.Grow(len(generatedHeader) + len("http {\n") + len(body) + len("}\n"))
	builder.WriteString(generatedHeader)
	builder.WriteString("http {\n")
	builder.Write(body)
	builder.WriteString("}\n")
	if builder.Len() > maxBytes {
		return nil, renderedSizeError(maxBytes, builder.Len())
	}
	return []byte(builder.String()), nil
}
