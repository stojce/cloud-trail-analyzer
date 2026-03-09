package parser

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
)

// CloudTrailEvent represents a single CloudTrail event
type CloudTrailEvent struct {
	EventName      string                 `json:"eventName"`
	EventTime      string                 `json:"eventTime"`
	SourceIPAddress string                `json:"sourceIPAddress"`
	UserIdentity   map[string]interface{} `json:"userIdentity"`
	Resources      []map[string]interface{} `json:"resources,omitempty"`
}

// Parser handles parsing of CloudTrail log files
type Parser struct {
	logger *slog.Logger
}

// NewParser creates a new instance of Parser
func NewParser(logger *slog.Logger) *Parser {
	if logger == nil {
		logger = slog.Default()
	}
	return &Parser{logger: logger}
}

// ParseLog parses a CloudTrail log from an io.Reader
func (p *Parser) ParseLog(reader io.Reader) ([]CloudTrailEvent, error) {
	var events []CloudTrailEvent
	p.logger.Info("Starting to parse CloudTrail log")

	decoder := json.NewDecoder(reader)
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("failed to read initial token: %w", err)
	}

	// Expect the first token to be '{' which starts the JSON object
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("expected opening brace, got: %v", token)
	}

	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			p.logger.Error("Error reading token", "error", err)
			continue
		}

		if key, ok := token.(string); ok {
			if key == "Records" {
				// We found the Records array
				token, err := decoder.Token()
				if err != nil {
					return nil, fmt.Errorf("failed to read records array start: %w", err)
				}
				if delim, ok := token.(json.Delim); !ok || delim != '[' {
					return nil, fmt.Errorf("expected array start for Records, got: %v", token)
				}

				// Now process each record in the array
				for decoder.More() {
					var event CloudTrailEvent
					err := decoder.Decode(&event)
					if err != nil {
						p.logger.Error("Failed to decode event", "error", err)
						continue
					}
					events = append(events, event)
				}
			} else {
				// Skip other fields by consuming the next token
				if err := decoder.Skip(); err != nil {
					return nil, fmt.Errorf("failed to skip field %s: %w", key, err)
				}
			}
		}
	}

	p.logger.Info("Successfully parsed CloudTrail log", "events_count", len(events))
	return events, nil
}

// ParseBytes is a convenience method that wraps ParseLog with a byte slice
func (p *Parser) ParseBytes(data []byte) ([]CloudTrailEvent, error) {
	return p.ParseLog(createByteReader(data))
}

// createByteReader creates an io.Reader from byte slice
func createByteReader(data []byte) io.Reader {
	return bytes.NewReader(data)
}

// Add bytes import if not present
var _ = bytes.NewReader