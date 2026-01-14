package parser

import (
	"encoding/json"
	"errors"
	"time"
)

// CloudTrailEvent represents a single CloudTrail event
type CloudTrailEvent struct {
	EventTime     time.Time         `json:"eventTime"`
	EventName     string           `json:"eventName"`
	EventSource   string           `json:"eventSource"`
	Username      string           `json:"username,omitempty"`
	SourceIP      string           `json:"sourceIPAddress"`
	UserAgent     string           `json:"userAgent"`
	Resources     []Resource       `json:"resources,omitempty"`
	EventType     string           `json:"eventType"`
	EventVersion  string           `json:"eventVersion"`
	AwsRegion     string           `json:"awsRegion"`
	ServiceName   string           `json:"serviceEventDetails,omitempty"`
}

// Resource represents a resource involved in the event
type Resource struct {
	ResourceType string `json:"resourceType,omitempty"`
	ResourceName string `json:"resourceName,omitempty"`
}

// EventFilter contains criteria for filtering events
type EventFilter struct {
	EventName   []string
	EventSource []string
	Username    []string
	StartTime   *time.Time
	EndTime     *time.Time
	AwsRegion   []string
}

// ParseEvents parses CloudTrail log data from JSON bytes
func ParseEvents(data []byte) ([]CloudTrailEvent, error) {
	var events []map[string]interface{}
	err := json.Unmarshal(data, &events)
	if err != nil {
		return nil, err
	}

	result := make([]CloudTrailEvent, 0, len(events))
	for _, e := range events {
		// Convert map to JSON and then back to struct
		bytes, err := json.Marshal(e)
		if err != nil {
			continue
		}
		
		var event CloudTrailEvent
		err = json.Unmarshal(bytes, &event)
		if err != nil {
			continue
		}
		
		result = append(result, event)
	}

	return result, nil
}

// FilterEvents applies filters to a slice of events
func FilterEvents(events []CloudTrailEvent, filter EventFilter) []CloudTrailEvent {
	filtered := make([]CloudTrailEvent, 0, len(events))

	for _, event := range events {
		if matchesFilter(event, filter) {
			filtered = append(filtered, event)
		}
	}

	return filtered
}

// matchesFilter checks if an event matches the given filter criteria
func matchesFilter(event CloudTrailEvent, filter EventFilter) bool {
	// Check EventName filter
	if len(filter.EventName) > 0 {
		match := false
		for _, name := range filter.EventName {
			if event.EventName == name {
				match = true
				break
			}
		}
		if !match {
			return false
		}
	}

	// Check EventSource filter
	if len(filter.EventSource) > 0 {
		match := false
		for _, source := range filter.EventSource {
			if event.EventSource == source {
				match = true
				break
			}
		}
		if !match {
			return false
		}
	}

	// Check Username filter
	if len(filter.Username) > 0 {
		match := false
		for _, username := range filter.Username {
			if event.Username == username {
				match = true
				break
			}
		}
		if !match {
			return false
		}
	}

	// Check Region filter
	if len(filter.AwsRegion) > 0 {
		match := false
		for _, region := range filter.AwsRegion {
			if event.AwsRegion == region {
				match = true
				break
			}
		}
		if !match {
			return false
		}
	}

	// Check time range filter
	if filter.StartTime != nil && event.EventTime.Before(*filter.StartTime) {
		return false
	}
	if filter.EndTime != nil && event.EventTime.After(*filter.EndTime) {
		return false
	}

	return true
}
