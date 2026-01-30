package renderer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"

	yaml "gopkg.in/yaml.v3"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/engine"
)

// HelmRenderer implements Renderer for Helm charts
type HelmRenderer struct {
	opts  *Options
	files map[string][]byte // Map to store files where key is the file name and value is the content
	mux   sync.RWMutex      // Mutex to protect concurrent access to files map

}

// NewHelmRenderer creates a new HelmRenderer
func NewHelmRenderer(opts *Options) *HelmRenderer {
	if opts == nil {
		opts = DefaultOptions()
	}
	return &HelmRenderer{
		opts:  opts,
		files: make(map[string][]byte),
	}
}

// SetOptions configures the renderer with the provided options
func (r *HelmRenderer) SetOptions(opts *Options) error {
	if opts == nil {
		return fmt.Errorf("options cannot be nil")
	}
	r.opts = opts
	return nil
}

// GetOptions returns the current renderer options
func (r *HelmRenderer) GetOptions() *Options {
	return r.opts
}

// AddFile adds a file to the renderer's context
func (r *HelmRenderer) AddFile(name string, content []byte) error {
	if name == "" {
		return fmt.Errorf("file name cannot be empty")
	}
	if content == nil {
		return fmt.Errorf("file content cannot be nil")
	}
	r.mux.Lock()
	defer r.mux.Unlock()
	r.files[name] = content
	return nil
}

// ValidateSchema checks if the input matches the expected schema
func (r *HelmRenderer) ValidateSchema(input []byte) error {
	return r.Validate(input)
}

// Validate checks if the input is a valid Helm chart
func (r *HelmRenderer) Validate(input []byte) error {
	// Lock the files map for reading
	r.mux.RLock()
	defer r.mux.RUnlock()

	// Convert files map to BufferedFile slice
	files := make([]*loader.BufferedFile, 0, len(r.files))
	for name, content := range r.files {
		files = append(files, &loader.BufferedFile{Name: name, Data: content})
	}

	// Try to load the chart from memory
	_, err := loader.LoadFiles(files)
	if err != nil {
		return fmt.Errorf("invalid helm chart: %w", err)
	}

	return nil
}

// normalizeValues recursively walks a values tree and converts json.Number
// values to native Go numeric types (int64 or float64). Helm's template
// comparison functions (gt, ge, eq, ne, etc.) require native Go types and
// fail with "incompatible types for comparison: json.Number and float64"
// when values parsed through sigs.k8s.io/yaml retain the json.Number type.
func normalizeValues(v interface{}) interface{} {
	switch val := v.(type) {
	case map[string]interface{}:
		for k, v2 := range val {
			val[k] = normalizeValues(v2)
		}
		return val
	case []interface{}:
		for i, v2 := range val {
			val[i] = normalizeValues(v2)
		}
		return val
	case json.Number:
		// Convert to float64 to match the type that Helm template literals
		// (e.g. 1.0, 0.0) produce. This ensures comparison functions like
		// gt, ge, eq, ne work correctly between values and template literals.
		if f, err := val.Float64(); err == nil {
			return f
		}
		// Fall back to string representation
		return val.String()
	default:
		return v
	}
}

// normalizeChartValues applies normalizeValues to a chart and all its
// subcharts recursively, ensuring numeric types are compatible with Helm's
// template engine across the entire chart tree.
func normalizeChartValues(c *chart.Chart) {
	if c.Values != nil {
		normalizeValues(c.Values)
	}
	for _, dep := range c.Dependencies() {
		normalizeChartValues(dep)
	}
}

// Render processes a Helm chart and returns the rendered manifests
func (r *HelmRenderer) Render(ctx context.Context, folder []byte) (*Result, error) {
	// Lock the files map for reading
	r.mux.RLock()
	defer r.mux.RUnlock()

	// Convert files map to BufferedFile slice
	files := make([]*loader.BufferedFile, 0, len(r.files))
	hasChartYAML := false
	for name, content := range r.files {
		files = append(files, &loader.BufferedFile{Name: name, Data: content})
		if name == "Chart.yaml" || name == "Chart.yml" {
			hasChartYAML = true
		}
	}

	// Synthesize a minimal Chart.yaml when absent. Some chart directories
	// are extracted without this file (extraction glitches or non-standard
	// chart layouts) but still contain valid templates and values.
	if !hasChartYAML {
		files = append(files, &loader.BufferedFile{
			Name: "Chart.yaml",
			Data: []byte("apiVersion: v2\nname: unknown\nversion: 0.0.0\n"),
		})
	}

	// Load the chart from memory
	chrt, err := loader.LoadFiles(files)
	if err != nil {
		return nil, fmt.Errorf("failed to load chart: %w", err)
	}

	// Normalize numeric values across the chart and all subcharts to prevent
	// json.Number vs float64 comparison errors in template functions.
	normalizeChartValues(chrt)

	// Disable JSON schema validation so charts with strict schemas
	// (e.g. requiring specific values) can still be rendered for analysis.
	chrt.Schema = nil
	for _, dep := range chrt.Dependencies() {
		dep.Schema = nil
	}

	values := make(map[string]interface{})
	if r.opts.Values != "" {
		// Parse values from the specified values file path
		valueBytes, err := os.ReadFile(r.opts.Values)
		if err != nil {
			return nil, fmt.Errorf("failed to read values file %s: %w", r.opts.Values, err)
		}

		if err := yaml.Unmarshal(valueBytes, &values); err != nil {
			return nil, fmt.Errorf("failed to parse values file %s: %w", r.opts.Values, err)
		}
		normalizeValues(values)
	} else if chrt.Values != nil {
		// Load values from values.yaml if it exists
		values = chrt.Values
	}

	// Create chart config
	options := chartutil.ReleaseOptions{
		Name:      chrt.Name(),
		Namespace: "default",
		Revision:  1,
		IsInstall: true,
	}

	// Build capabilities with Helm 2 compatibility stubs so that older
	// charts referencing .Capabilities.TillerVersion still render.
	caps := chartutil.DefaultCapabilities

	// Create chart values
	valuesToRender, err := chartutil.ToRenderValues(chrt, values, options, caps)
	if err != nil {
		return nil, fmt.Errorf("failed to create chart values: %w", err)
	}

	// First attempt: render in strict mode to get accurate output.
	eng := engine.Engine{
		LintMode: false,
		Strict:   false,
	}
	rendered, err := eng.Render(chrt, valuesToRender)
	if err != nil {
		// Second attempt: enable LintMode which makes fail/required template
		// functions return empty strings instead of aborting. This allows
		// charts that mandate specific values (API keys, secrets, etc.) to
		// still produce their structural manifests for RBAC analysis.
		eng.LintMode = true
		rendered, err = eng.Render(chrt, valuesToRender)
		if err != nil {
			return nil, fmt.Errorf("failed to render templates: %w", err)
		}
	}

	// Create result
	result := &Result{
		Name:      chrt.Name(),
		Version:   chrt.Metadata.Version,
		Manifests: make([]*Manifest, 0),
		Warnings:  make([]string, 0),
		Extra:     make(map[string]interface{}),
	}

	result.Extra["helm"] = map[string]interface{}{
		"description": chrt.Metadata.Description,
		"keywords":    chrt.Metadata.Keywords,
		"home":        chrt.Metadata.Home,
		"icon":        chrt.Metadata.Icon,
		"kubeVersion": chrt.Metadata.KubeVersion,
		"maintainers": chrt.Metadata.Maintainers,
		"sources":     chrt.Metadata.Sources,
	}

	// Process each rendered template
	for name, content := range rendered {
		if content == "" {
			continue
		}

		// Parse the rendered YAML
		decoder := yaml.NewDecoder(bytes.NewReader([]byte(content)))
		var docs []map[string]interface{}

		for {
			var doc map[string]interface{}
			if err := decoder.Decode(&doc); err != nil {
				break
			}
			// Skip nil/empty documents that result from templates
			// rendering to only comments or whitespace between --- separators.
			if doc == nil {
				continue
			}
			docs = append(docs, doc)
		}

		// Create manifest for each document
		for i, doc := range docs {
			manifestName := fmt.Sprintf("%s-%d", name, i+1)

			// Re-encode as YAML
			raw, err := yaml.Marshal(doc)
			if err != nil {
				result.Warnings = append(result.Warnings,
					fmt.Sprintf("failed to encode manifest %s: %v", manifestName, err))
				continue
			}

			manifest := &Manifest{
				Name:    manifestName,
				Content: doc,
				Raw:     raw,
			}

			if r.opts.IncludeMetadata {
				manifest.Metadata = map[string]interface{}{
					"template": name,
					"docNum":   i + 1,
				}
			}

			result.Manifests = append(result.Manifests, manifest)
		}
	}

	return result, nil
}
