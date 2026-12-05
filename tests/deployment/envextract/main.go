// Command envextract parses rendered Docker Compose or multi-document Kubernetes/Helm
// YAML from stdin and emits the target container's effective KEY=VALUE environment.
// It is used by deployment security smoke tests so `ai-gateway -validate-config`
// validates actual rendered manifests rather than hardcoded test variables.
package main

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type rewriteFlag struct {
	pairs [][2]string
}

func (r *rewriteFlag) String() string { return "" }

func (r *rewriteFlag) Set(val string) error {
	from, to, ok := strings.Cut(val, "=")
	if !ok || from == "" {
		return fmt.Errorf("invalid -rewrite-cert %q: expected <from>=<to>", val)
	}
	r.pairs = append(r.pairs, [2]string{from, to})
	return nil
}

func (r *rewriteFlag) apply(s string) string {
	for _, p := range r.pairs {
		s = strings.ReplaceAll(s, p[0], p[1])
	}
	return s
}

func main() {
	mode := flag.String("mode", "", "input manifest mode: compose or k8s")
	service := flag.String("service", "", "compose service name (for -mode=compose)")
	kind := flag.String("kind", "", "Kubernetes resource kind: Deployment or Job (for -mode=k8s)")
	container := flag.String("container", "", "container name (optional for -mode=k8s; defaults to first container)")
	nulDelim := flag.Bool("nul", false, "emit NUL-delimited KEY=VALUE records")
	var rewrites rewriteFlag
	flag.Var(&rewrites, "rewrite-cert", "rewrite substring <containerPath>=<hostPath> in extracted values (repeatable)")
	flag.Parse()

	var envMap map[string]string
	var err error
	switch *mode {
	case "compose":
		envMap, err = extractComposeEnv(os.Stdin, *service)
	case "k8s":
		envMap, err = extractK8sEnv(os.Stdin, *kind, *container)
	default:
		err = fmt.Errorf("unsupported -mode %q (expected compose or k8s)", *mode)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "envextract: %v\n", err)
		os.Exit(1)
	}

	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := rewrites.apply(envMap[k])
		if *nulDelim {
			fmt.Printf("%s=%s\x00", k, v)
		} else {
			fmt.Printf("%s=%s\n", k, v)
		}
	}
}

func extractComposeEnv(r io.Reader, serviceName string) (map[string]string, error) {
	if strings.TrimSpace(serviceName) == "" {
		return nil, errors.New("-service is required for -mode=compose")
	}
	var doc struct {
		Services map[string]struct {
			Environment yaml.Node `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode compose yaml: %w", err)
	}
	svc, ok := doc.Services[serviceName]
	if !ok {
		return nil, fmt.Errorf("compose service %q not found", serviceName)
	}
	out := make(map[string]string)
	switch svc.Environment.Kind {
	case 0:
		return out, nil
	case yaml.MappingNode:
		for i := 0; i+1 < len(svc.Environment.Content); i += 2 {
			k := svc.Environment.Content[i].Value
			vNode := svc.Environment.Content[i+1]
			if vNode.Tag == "!!null" {
				continue
			}
			out[k] = vNode.Value
		}
	case yaml.SequenceNode:
		for _, item := range svc.Environment.Content {
			k, v, ok := strings.Cut(item.Value, "=")
			if ok && k != "" {
				out[k] = v
			}
		}
	default:
		return nil, fmt.Errorf("unexpected environment node kind for service %q", serviceName)
	}
	return out, nil
}

type k8sDoc struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Data       map[string]string `yaml:"data"`
	StringData map[string]string `yaml:"stringData"`
	Spec       struct {
		Template struct {
			Spec struct {
				Containers []k8sContainer `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

type k8sContainer struct {
	Name    string `yaml:"name"`
	EnvFrom []struct {
		SecretRef *struct {
			Name string `yaml:"name"`
		} `yaml:"secretRef"`
	} `yaml:"envFrom"`
	Env []struct {
		Name      string `yaml:"name"`
		Value     string `yaml:"value"`
		ValueFrom *struct {
			SecretKeyRef *struct {
				Name string `yaml:"name"`
				Key  string `yaml:"key"`
			} `yaml:"secretKeyRef"`
		} `yaml:"valueFrom"`
	} `yaml:"env"`
}

func extractK8sEnv(r io.Reader, wantKind, wantContainer string) (map[string]string, error) {
	if strings.TrimSpace(wantKind) == "" {
		return nil, errors.New("-kind is required for -mode=k8s")
	}
	dec := yaml.NewDecoder(r)
	secrets := make(map[string]map[string]string)
	var target *k8sDoc
	for {
		var doc k8sDoc
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("decode k8s yaml: %w", err)
		}
		if doc.Kind == "" {
			continue
		}
		if doc.Kind == "Secret" && doc.Metadata.Name != "" {
			sec := make(map[string]string, len(doc.Data)+len(doc.StringData))
			for k, b64 := range doc.Data {
				decoded, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
				if decErr != nil {
					return nil, fmt.Errorf("decode secret %s[%s]: %w", doc.Metadata.Name, k, decErr)
				}
				sec[k] = string(decoded)
			}
			for k, v := range doc.StringData {
				sec[k] = v
			}
			secrets[doc.Metadata.Name] = sec
		}
		if strings.EqualFold(doc.Kind, wantKind) && target == nil {
			cp := doc
			target = &cp
		}
	}
	if target == nil {
		return nil, fmt.Errorf("kubernetes %s resource not found in manifest", wantKind)
	}
	containers := target.Spec.Template.Spec.Containers
	if len(containers) == 0 {
		return nil, fmt.Errorf("kubernetes %s has no containers", wantKind)
	}
	var chosen *k8sContainer
	if wantContainer == "" {
		chosen = &containers[0]
	} else {
		for i := range containers {
			if containers[i].Name == wantContainer {
				chosen = &containers[i]
				break
			}
		}
	}
	if chosen == nil {
		return nil, fmt.Errorf("container %q not found in %s", wantContainer, wantKind)
	}

	out := make(map[string]string)
	for _, ef := range chosen.EnvFrom {
		if ef.SecretRef != nil {
			for k, v := range secrets[ef.SecretRef.Name] {
				out[k] = v
			}
		}
	}
	for _, e := range chosen.Env {
		if e.Name == "" {
			continue
		}
		if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil {
			ref := e.ValueFrom.SecretKeyRef
			if sec, ok := secrets[ref.Name]; ok {
				out[e.Name] = sec[ref.Key]
			}
			continue
		}
		out[e.Name] = e.Value
	}
	return out, nil
}
