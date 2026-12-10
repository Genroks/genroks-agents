// Package plist decodes Apple XML property lists into plain Go values.
//
// Binary property lists are first converted to XML with the system tool
// plutil (see the macOS collectors). Only the types that appear in
// configuration files are supported.
package plist

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Dict is a decoded <dict>.
type Dict map[string]any

// IsBinary reports whether data is a binary property list.
func IsBinary(data []byte) bool {
	return bytes.HasPrefix(data, []byte("bplist"))
}

// Parse decodes an XML property list. The root must be a <dict>.
func Parse(data []byte) (Dict, error) {
	v, err := ParseValue(data)
	if err != nil {
		return nil, err
	}
	d, ok := v.(Dict)
	if !ok {
		return nil, errors.New("plist: root is not a dict")
	}
	return d, nil
}

// ParseValue decodes an XML property list with any root type (InstallHistory
// .plist, for example, has an array at its root).
func ParseValue(data []byte) (any, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, errors.New("plist: no root value")
			}
			return nil, fmt.Errorf("plist: %w", err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local == "plist" {
			continue
		}
		return decodeValue(dec, start)
	}
}

func decodeValue(dec *xml.Decoder, start xml.StartElement) (any, error) {
	switch start.Name.Local {
	case "dict":
		return decodeDict(dec)
	case "array":
		return decodeArray(dec)
	case "true":
		return true, dec.Skip()
	case "false":
		return false, dec.Skip()
	}
	text, err := readText(dec)
	if err != nil {
		return nil, err
	}
	switch start.Name.Local {
	case "string":
		return text, nil
	case "integer":
		n, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("plist: bad integer %q", text)
		}
		return n, nil
	case "real":
		f, err := strconv.ParseFloat(strings.TrimSpace(text), 64)
		if err != nil {
			return nil, fmt.Errorf("plist: bad real %q", text)
		}
		return f, nil
	case "date":
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(text))
		if err != nil {
			return nil, fmt.Errorf("plist: bad date %q", text)
		}
		return t, nil
	case "data":
		clean := strings.Join(strings.Fields(text), "")
		b, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			return nil, fmt.Errorf("plist: bad data")
		}
		return b, nil
	default:
		return nil, fmt.Errorf("plist: unsupported element <%s>", start.Name.Local)
	}
}

func decodeDict(dec *xml.Decoder) (Dict, error) {
	d := Dict{}
	key := ""
	haveKey := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("plist: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "key" {
				k, err := readText(dec)
				if err != nil {
					return nil, err
				}
				key, haveKey = k, true
				continue
			}
			if !haveKey {
				return nil, errors.New("plist: value without key")
			}
			v, err := decodeValue(dec, t)
			if err != nil {
				return nil, err
			}
			d[key] = v
			haveKey = false
		case xml.EndElement:
			return d, nil
		}
	}
}

func decodeArray(dec *xml.Decoder) ([]any, error) {
	var a []any
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("plist: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			v, err := decodeValue(dec, t)
			if err != nil {
				return nil, err
			}
			a = append(a, v)
		case xml.EndElement:
			return a, nil
		}
	}
}

func readText(dec *xml.Decoder) (string, error) {
	var sb strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", fmt.Errorf("plist: %w", err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			sb.Write(t)
		case xml.EndElement:
			return sb.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("plist: unexpected <%s>", t.Name.Local)
		}
	}
}

// Bool returns a boolean key, or nil when it is missing or not a boolean.
func (d Dict) Bool(key string) *bool {
	if v, ok := d[key].(bool); ok {
		return &v
	}
	return nil
}

// Int returns an integer key, or nil when it is missing or not an integer.
func (d Dict) Int(key string) *int64 {
	switch v := d[key].(type) {
	case int64:
		return &v
	case bool:
		// Some tools store 0/1 flags as booleans and others as integers.
		n := int64(0)
		if v {
			n = 1
		}
		return &n
	}
	return nil
}

// String returns a string key, or "" when it is missing.
func (d Dict) String(key string) string {
	s, _ := d[key].(string)
	return s
}

// Time returns a date key, or nil when it is missing.
func (d Dict) Time(key string) *time.Time {
	if v, ok := d[key].(time.Time); ok {
		return &v
	}
	return nil
}

// Array returns an array key, or nil.
func (d Dict) Array(key string) []any {
	a, _ := d[key].([]any)
	return a
}
