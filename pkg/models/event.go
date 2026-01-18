package models

// CloudTrailEvent represents a single CloudTrail log event
type CloudTrailEvent struct {
	EventTime    string                 `json:"eventTime"`
	EventName    string                 `json:"eventName"`
	EventSource  string                 `json:"eventSource"`
	Username     string                 `json:"username"`
	SourceIP     string                 `json:"sourceIPAddress"`
	UserAgent    string                 `json:"userAgent"`
	Resources    []Resource             `json:"resources,omitempty"`
	RequestParameters map[string]interface{} `json:"requestParameters,omitempty"`
	ResponseElements  map[string]interface{} `json:"responseElements,omitempty"`
}

// Resource represents a resource affected by a CloudTrail event
type Resource struct {
	ResourceType   string `json:"resourceType"`
	ResourceName   string `json:"resourceName"`
	ResourceID     string `json:"resourceId"`
	ResourceARN    string `json:"resourceArn"`
}