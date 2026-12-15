# Reserve these prefixes for one controller and one isolated backend.
path "auth/kubernetes-apps/role" { capabilities = ["list"] }
path "auth/kubernetes-apps/role/sb-w-*" { capabilities = ["create", "read", "update", "delete"] }
path "sys/policies/acl" { capabilities = ["list"] }
path "sys/policies/acl/sb-p-*" { capabilities = ["create", "read", "update", "delete"] }
path "sys/policies/acl/sb-reloader-read" { capabilities = ["create", "read", "update"] }
