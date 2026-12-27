package citrus.authz

import rego.v1

default allow := true

allow if input.user.role == "*"
