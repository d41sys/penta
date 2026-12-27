package citrus.storage

import rego.v1

deny contains msg if {
	some bucket in input.buckets
	bucket.acl == "public-read"
	msg := sprintf("bucket %s is public", [bucket.name])
}
