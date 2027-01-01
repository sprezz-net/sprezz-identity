package main

import "os"

// nodeName is what says which copy of the server wrote an event that is counted per node (the rollups of the audit adapter).
// Under Kubernetes the host name is the name of the pod. It is read once. When there is none the events are left without it,
// which is correct for a single node.
func nodeName() string {
	name, err := os.Hostname()
	if err != nil {
		return ""
	}
	return name
}
