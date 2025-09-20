package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type LinkResult struct {
	URL     string `json:"url"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Status  int    `json:"status"`
	Error   string `json:"error,omitempty"`
	Working bool   `json:"working"`
}

type Config struct {
	Directory      string
	Extensions     []string
	Timeout        time.Duration
	Concurrent     int
	Verbose        bool
	IgnoreHTTPS    bool
	OutputFormat   string
	OutputFile     string
	FollowSymlinks bool
	MaxRetries     int
	RetryDelay     time.Duration
	ExcludeURLs    []string
	OnlyBroken     bool
}

type Summary struct {
	Total   int `json:"total"`
	Working int `json:"working"`
	Broken  int `json:"broken"`
}

func main() {
	var config Config
	var extensionList, excludeList string

	flag.StringVar(&config.Directory, "dir", ".", "Directory to scan for files")
	flag.StringVar(&extensionList, "ext", "md,txt,rst,html", "Comma-separated list of file extensions")
	flag.DurationVar(&config.Timeout, "timeout", 10*time.Second, "HTTP request timeout")
	flag.IntVar(&config.Concurrent, "concurrent", 10, "Number of concurrent requests")
	flag.BoolVar(&config.Verbose, "verbose", false, "Verbose output")
	flag.BoolVar(&config.IgnoreHTTPS, "ignore-https", false, "Skip HTTPS certificate verification")
	flag.StringVar(&config.OutputFormat, "format", "text", "Output format: text, json, csv")
	flag.StringVar(&config.OutputFile, "output", "", "Output file (default: stdout)")
	flag.BoolVar(&config.FollowSymlinks, "follow-symlinks", false, "Follow symbolic links")
	flag.IntVar(&config.MaxRetries, "retries", 1, "Number of retries for failed requests")
	flag.DurationVar(&config.RetryDelay, "retry-delay", 1*time.Second, "Delay between retries")
	flag.StringVar(&excludeList, "exclude", "", "Comma-separated list of URLs to exclude")
	flag.BoolVar(&config.OnlyBroken, "only-broken", false, "Only show broken links")

	// Add version flag
	version := flag.Bool("version", false, "Show version information")
	flag.Parse()

	if *version {
		fmt.Println("Link Checker v1.2.0")
		fmt.Println("A fast and reliable link checker for documentation")
		return
	}

	// Parse extensions
	config.Extensions = parseCommaSeparated(extensionList)
	for i, ext := range config.Extensions {
		if !strings.HasPrefix(ext, ".") {
			config.Extensions[i] = "." + ext
		}
	}

	// Parse exclude URLs
	config.ExcludeURLs = parseCommaSeparated(excludeList)

	// Validate directory
	if _, err := os.Stat(config.Directory); os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "❌ Directory does not exist: %s\n", config.Directory)
		os.Exit(1)
	}

	if !config.OnlyBroken {
		fmt.Printf("🔍 Scanning directory: %s\n", config.Directory)
		fmt.Printf("📁 File extensions: %v\n", config.Extensions)
		fmt.Printf("⏱️  Timeout: %v\n", config.Timeout)
		fmt.Printf("🔀 Concurrent requests: %d\n", config.Concurrent)
		if len(config.ExcludeURLs) > 0 {
			fmt.Printf("🚫 Excluding URLs: %v\n", config.ExcludeURLs)
		}
		fmt.Println()
	}

	links, err := findLinks(config)
	if err != nil {
		fmt.Fprintf(os.Stderr, "❌ Error finding links: %v\n", err)
		os.Exit(1)
	}

	if len(links) == 0 {
		fmt.Println("ℹ️  No links found in the specified files.")
		return
	}

	if !config.OnlyBroken {
		fmt.Printf("Found %d unique links to check...\n\n", len(links))
	}

	results := checkLinks(links, config)

	if err := outputResults(results, config); err != nil {
		fmt.Fprintf(os.Stderr, "❌ Error writing output: %v\n", err)
		os.Exit(1)
	}
}

func parseCommaSeparated(input string) []string {
	if input == "" {
		return []string{}
	}
	parts := strings.Split(input, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

func findLinks(config Config) ([]LinkResult, error) {
	var links []LinkResult
	seen := make(map[string]bool)

	// Improved URL regex patterns
	urlPatterns := []*regexp.Regexp{
		regexp.MustCompile(`https?://[^\s\)>\]"']+`),               // Basic HTTP/HTTPS URLs
		regexp.MustCompile(`\[([^\]]*)\]\(([^)]+)\)`),              // Markdown links [text](url)
		regexp.MustCompile(`<(https?://[^>]+)>`),                   // Angle bracket URLs <url>
		regexp.MustCompile(`href=["']([^"']*https?://[^"']*)["']`), // HTML href attributes
		regexp.MustCompile(`src=["']([^"']*https?://[^"']*)["']`),  // HTML src attributes
		regexp.MustCompile(`url\(["']?(https?://[^"')]+)["']?\)`),  // CSS url() values
	}

	walkFunc := filepath.Walk
	if config.FollowSymlinks {
		walkFunc = filepath.Walk // Go 1.16+ automatically follows symlinks in Walk
	}

	err := walkFunc(config.Directory, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() {
			return nil
		}

		// Skip hidden files and directories
		if strings.HasPrefix(filepath.Base(path), ".") {
			return nil
		}

		ext := filepath.Ext(path)
		validExt := false
		for _, validExtension := range config.Extensions {
			if strings.EqualFold(ext, validExtension) {
				validExt = true
				break
			}
		}

		if !validExt {
			return nil
		}

		file, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("failed to open %s: %w", path, err)
		}
		defer file.Close()

		scanner := bufio.NewScanner(file)
		lineNum := 0

		for scanner.Scan() {
			lineNum++
			line := scanner.Text()
			lineUrls := make(map[string]bool)

			for _, pattern := range urlPatterns {
				matches := pattern.FindAllStringSubmatch(line, -1)
				for _, match := range matches {
					var url string

					if len(match) > 2 && match[2] != "" {
						url = match[2]
					} else if len(match) > 1 {
						url = match[1]
					} else {
						url = match[0]
					}

					// Clean up the URL
					url = strings.TrimSpace(url)
					url = strings.TrimRight(url, ".,;!?)")

					// Skip if it's not a valid HTTP/HTTPS URL
					if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
						continue
					}

					// Check if URL should be excluded
					if shouldExcludeURL(url, config.ExcludeURLs) {
						continue
					}

					uniqueKey := fmt.Sprintf("%s:%s:%d", url, path, lineNum)

					if lineUrls[url] || seen[uniqueKey] {
						continue
					}

					lineUrls[url] = true
					seen[uniqueKey] = true

					links = append(links, LinkResult{
						URL:  url,
						File: path,
						Line: lineNum,
					})
				}
			}
		}

		if err := scanner.Err(); err != nil {
			return fmt.Errorf("error reading %s: %w", path, err)
		}

		return nil
	})

	return links, err
}

func shouldExcludeURL(url string, excludeList []string) bool {
	for _, exclude := range excludeList {
		if strings.Contains(url, exclude) {
			return true
		}
	}
	return false
}

func checkLinks(links []LinkResult, config Config) []LinkResult {
	results := make([]LinkResult, len(links))
	copy(results, links)

	client := createHTTPClient(config)

	jobs := make(chan int, len(results))
	var wg sync.WaitGroup

	for i := 0; i < config.Concurrent; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				checkLinkWithRetry(client, &results[index], config)
				if config.Verbose && !config.OnlyBroken {
					status := "✅"
					if !results[index].Working {
						status = "❌"
					}
					fmt.Printf("%s %s (in %s:%d)\n",
						status, results[index].URL, results[index].File, results[index].Line)
				} else if !config.OnlyBroken {
					if results[index].Working {
						fmt.Print(".")
					} else {
						fmt.Print("x")
					}
				}
			}
		}()
	}

	for i := range results {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	if !config.Verbose && !config.OnlyBroken {
		fmt.Println()
	}

	return results
}

func createHTTPClient(config Config) *http.Client {
	client := &http.Client{
		Timeout: config.Timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	if config.IgnoreHTTPS {
		client.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
			},
		}
	}

	return client
}

func checkLinkWithRetry(client *http.Client, result *LinkResult, config Config) {
	var lastErr error

	for attempt := 0; attempt <= config.MaxRetries; attempt++ {
		if attempt > 0 {
			time.Sleep(config.RetryDelay)
		}

		if checkLink(client, result) {
			return // Success
		}

		lastErr = fmt.Errorf(result.Error)
	}

	// All attempts failed
	if lastErr != nil {
		result.Error = lastErr.Error()
	}
}

func checkLink(client *http.Client, result *LinkResult) bool {
	methods := []string{"HEAD", "GET"}

	for _, method := range methods {
		req, err := http.NewRequest(method, result.URL, nil)
		if err != nil {
			result.Error = err.Error()
			result.Working = false
			return false
		}

		req.Header.Set("User-Agent", "Link-Checker/1.2.0 (+https://github.com/yourname/link-checker)")
		req.Header.Set("Accept", "*/*")

		resp, err := client.Do(req)
		if err != nil {
			if method == "HEAD" {
				continue // Try GET request
			}
			result.Error = err.Error()
			result.Working = false
			return false
		}
		defer resp.Body.Close()

		result.Status = resp.StatusCode
		result.Working = resp.StatusCode >= 200 && resp.StatusCode < 400

		if !result.Working && resp.StatusCode != 405 { // 405 = Method Not Allowed
			result.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}

		return true // Request completed successfully
	}

	return false
}

func outputResults(results []LinkResult, config Config) error {
	// Sort results by file, then by line number
	sort.Slice(results, func(i, j int) bool {
		if results[i].File == results[j].File {
			return results[i].Line < results[j].Line
		}
		return results[i].File < results[j].File
	})

	var output *os.File = os.Stdout
	if config.OutputFile != "" {
		var err error
		output, err = os.Create(config.OutputFile)
		if err != nil {
			return fmt.Errorf("failed to create output file: %w", err)
		}
		defer output.Close()
	}

	switch config.OutputFormat {
	case "json":
		return outputJSON(output, results, config)
	case "csv":
		return outputCSV(output, results, config)
	default:
		return outputText(output, results, config)
	}
}

func outputJSON(output *os.File, results []LinkResult, config Config) error {
	summary := calculateSummary(results)

	data := struct {
		Summary Summary      `json:"summary"`
		Results []LinkResult `json:"results"`
	}{
		Summary: summary,
		Results: filterResults(results, config.OnlyBroken),
	}

	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	return encoder.Encode(data)
}

func outputCSV(output *os.File, results []LinkResult, config Config) error {
	fmt.Fprintln(output, "URL,File,Line,Status,Working,Error")

	filteredResults := filterResults(results, config.OnlyBroken)
	for _, result := range filteredResults {
		fmt.Fprintf(output, "%q,%q,%d,%d,%t,%q\n",
			result.URL, result.File, result.Line, result.Status, result.Working, result.Error)
	}

	return nil
}

func outputText(output *os.File, results []LinkResult, config Config) error {
	summary := calculateSummary(results)
	brokenLinks := getBrokenLinks(results)

	if !config.OnlyBroken {
		fmt.Fprintf(output, "\n📊 Summary:\n")
		fmt.Fprintf(output, "✅ Working links: %d\n", summary.Working)
		fmt.Fprintf(output, "❌ Broken links: %d\n", summary.Broken)
		fmt.Fprintf(output, "📈 Total checked: %d\n\n", summary.Total)
	}

	if len(brokenLinks) > 0 {
		if !config.OnlyBroken {
			fmt.Fprintf(output, "🚨 Broken links details:\n")
			fmt.Fprintf(output, "%s\n", strings.Repeat("-", 80))
		}

		for _, result := range brokenLinks {
			fmt.Fprintf(output, "❌ %s\n", result.URL)
			fmt.Fprintf(output, "   📁 File: %s:%d\n", result.File, result.Line)
			if result.Error != "" {
				fmt.Fprintf(output, "   ⚠️  Error: %s\n", result.Error)
			} else {
				fmt.Fprintf(output, "   📊 Status: %d\n", result.Status)
			}
			fmt.Fprintf(output, "\n")
		}

		if !config.OnlyBroken {
			os.Exit(1)
		}
	} else if !config.OnlyBroken {
		fmt.Fprintf(output, "🎉 All links are working!\n")
	}

	return nil
}

func calculateSummary(results []LinkResult) Summary {
	var working, broken int
	for _, result := range results {
		if result.Working {
			working++
		} else {
			broken++
		}
	}
	return Summary{
		Total:   len(results),
		Working: working,
		Broken:  broken,
	}
}

func getBrokenLinks(results []LinkResult) []LinkResult {
	var broken []LinkResult
	for _, result := range results {
		if !result.Working {
			broken = append(broken, result)
		}
	}
	return broken
}

func filterResults(results []LinkResult, onlyBroken bool) []LinkResult {
	if !onlyBroken {
		return results
	}
	return getBrokenLinks(results)
}
