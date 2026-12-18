package ui

import "errors"

// ErrUIDisabled is returned by DistFS when the binary is compiled with -tags noui.
var ErrUIDisabled = errors.New("ui: embedded operator UI disabled (built with -tags noui)")

// ContentSecurityPolicy is the strict CSP enforced on embedded Operator UI and Control Plane routes.
const ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'"
