//go:build ignore

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type guide struct {
	Slug        string
	Title       string
	Description string
	SourcePath  string
	OutputPath  string
	Code        string
	IsMarkdown  bool
	Content     string
}

func main() {
	guidesDir := "examples/guides"
	templatesGuidesDir := "templates/guides"
	docsGuidesDir := "docs/guides"

	if err := os.MkdirAll(docsGuidesDir, 0755); err != nil {
		fmt.Printf("Error creating %s: %v\n", docsGuidesDir, err)
		os.Exit(1)
	}

	guides := make([]guide, 0)
	seenSlugs := make(map[string]bool)

	// 1. Process Terraform example guides from examples/guides/*.tf
	if entries, err := os.ReadDir(guidesDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}

			name := entry.Name()
			if filepath.Ext(name) != ".tf" {
				continue
			}

			sourcePath := filepath.Join(guidesDir, name)
			raw, err := os.ReadFile(sourcePath)
			if err != nil {
				fmt.Printf("Error reading %s: %v\n", sourcePath, err)
				os.Exit(1)
			}

			slug := strings.TrimSuffix(name, filepath.Ext(name))
			title := deriveTitle(slug)
			description := fmt.Sprintf("Terraform guide for the %s scenario.", strings.TrimPrefix(title, "ClearPass "))
			outputPath := filepath.Join(docsGuidesDir, slug+".md")

			seenSlugs[slug] = true
			guides = append(guides, guide{
				Slug:        slug,
				Title:       title,
				Description: description,
				SourcePath:  sourcePath,
				OutputPath:  outputPath,
				Code:        strings.TrimRight(string(raw), "\n") + "\n",
				IsMarkdown:  false,
			})
		}
	}

	// 2. Process Markdown documentation guides from templates/guides/*.md and examples/guides/*.md
	for _, dir := range []string{templatesGuidesDir, guidesDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}

		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}

			name := entry.Name()
			if filepath.Ext(name) != ".md" {
				continue
			}

			slug := strings.TrimSuffix(name, filepath.Ext(name))
			if slug == "index" || slug == "changelog" || seenSlugs[slug] {
				continue
			}

			sourcePath := filepath.Join(dir, name)
			raw, err := os.ReadFile(sourcePath)
			if err != nil {
				fmt.Printf("Error reading %s: %v\n", sourcePath, err)
				os.Exit(1)
			}

			content := string(raw)
			title, desc := parseFrontmatter(content)
			if title == "" {
				title = deriveTitle(slug)
			}
			if desc == "" {
				desc = fmt.Sprintf("Terraform guide for %s.", strings.TrimPrefix(title, "ClearPass "))
			}
			outputPath := filepath.Join(docsGuidesDir, slug+".md")

			seenSlugs[slug] = true
			guides = append(guides, guide{
				Slug:        slug,
				Title:       title,
				Description: desc,
				SourcePath:  sourcePath,
				OutputPath:  outputPath,
				IsMarkdown:  true,
				Content:     content,
			})
		}
	}

	if len(guides) == 0 {
		fmt.Printf("No guide files found\n")
		os.Exit(1)
	}

	sort.Slice(guides, func(i, j int) bool {
		return guides[i].Slug < guides[j].Slug
	})

	for _, g := range guides {
		if g.IsMarkdown {
			if err := os.WriteFile(g.OutputPath, []byte(g.Content), 0644); err != nil {
				fmt.Printf("Error writing %s: %v\n", g.OutputPath, err)
				os.Exit(1)
			}
		} else {
			page := renderGuidePage(g)
			if err := os.WriteFile(g.OutputPath, []byte(page), 0644); err != nil {
				fmt.Printf("Error writing %s: %v\n", g.OutputPath, err)
				os.Exit(1)
			}
		}
		fmt.Printf("Generated %s from %s\n", g.OutputPath, g.SourcePath)
	}

	indexPath := filepath.Join(docsGuidesDir, "index.md")
	index := renderIndexPage(guides)
	if err := os.WriteFile(indexPath, []byte(index), 0644); err != nil {
		fmt.Printf("Error writing %s: %v\n", indexPath, err)
		os.Exit(1)
	}

	fmt.Printf("Generated %s\n", indexPath)
}

func parseFrontmatter(content string) (title string, desc string) {
	trimmed := strings.TrimSpace(content)
	if !strings.HasPrefix(trimmed, "---") {
		return "", ""
	}

	parts := strings.SplitN(trimmed, "---", 3)
	if len(parts) < 3 {
		return "", ""
	}

	lines := strings.Split(parts[1], "\n")
	var capturingDesc bool
	var descLines []string

	for _, line := range lines {
		lineTrimmed := strings.TrimSpace(line)
		if strings.HasPrefix(lineTrimmed, "page_title:") {
			val := strings.TrimSpace(strings.TrimPrefix(lineTrimmed, "page_title:"))
			title = strings.Trim(val, `"'`)
			capturingDesc = false
		} else if strings.HasPrefix(lineTrimmed, "description:") {
			val := strings.TrimSpace(strings.TrimPrefix(lineTrimmed, "description:"))
			if val == "|-" || val == "|" || val == ">-" || val == ">" {
				capturingDesc = true
			} else {
				desc = strings.Trim(val, `"'`)
				capturingDesc = false
			}
		} else if capturingDesc {
			if strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "\t") {
				descLines = append(descLines, strings.TrimSpace(line))
			} else if lineTrimmed == "" {
				continue
			} else {
				capturingDesc = false
			}
		}
	}

	if len(descLines) > 0 && desc == "" {
		desc = strings.Join(descLines, " ")
	}

	return title, desc
}

func deriveTitle(slug string) string {
	tokens := strings.Split(slug, "_")
	parts := make([]string, 0, len(tokens))
	for _, t := range tokens {
		switch strings.ToLower(t) {
		case "tacacs":
			parts = append(parts, "TACACS+")
		case "junos":
			parts = append(parts, "Junos")
		case "example":
			parts = append(parts, "Example")
		case "import":
			parts = append(parts, "Import")
		case "api":
			parts = append(parts, "API")
		case "explorer":
			parts = append(parts, "Explorer")
		default:
			if t == "" {
				continue
			}
			parts = append(parts, strings.ToUpper(t[:1])+strings.ToLower(t[1:]))
		}
	}

	if len(parts) == 0 {
		return "ClearPass Guide"
	}

	return "ClearPass " + strings.Join(parts, " ")
}

func renderGuidePage(g guide) string {
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString(fmt.Sprintf("page_title: \"%s\"\n", g.Title))
	b.WriteString("subcategory: \"Configuration Guides\"\n")
	b.WriteString("description: |-\n")
	b.WriteString("  ")
	b.WriteString(g.Description)
	b.WriteString("\n")
	b.WriteString("---\n\n")
	b.WriteString("# ")
	b.WriteString(g.Title)
	b.WriteString("\n\n")
	b.WriteString("This guide is generated from `")
	b.WriteString(g.SourcePath)
	b.WriteString("` and shows a full Terraform example.\n\n")
	b.WriteString("```terraform\n")
	b.WriteString(g.Code)
	b.WriteString("```\n")

	return b.String()
}

func renderIndexPage(guides []guide) string {
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("page_title: \"Guides\"\n")
	b.WriteString("subcategory: \"Configuration Guides\"\n")
	b.WriteString("description: |-\n")
	b.WriteString("  Practical, generated guides for common ClearPass Terraform setups.\n")
	b.WriteString("---\n\n")
	b.WriteString("# Guides\n\n")
	b.WriteString("Use these generated guides as end-to-end examples and configuration guides for specific ClearPass scenarios.\n\n")
	b.WriteString("## Available Guides\n\n")

	for _, g := range guides {
		b.WriteString(fmt.Sprintf("- [%s](./%s.md) - %s\n", g.Title, g.Slug, g.Description))
	}
	b.WriteString("\n")

	return b.String()
}
