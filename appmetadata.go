package fee

import (
	"fmt"
	"math"
	"strconv"
)

// maxAppMetadataDepth bounds how deeply [normalizeAppMetadata] descends, so
// metadata that contains itself fails instead of recursing without end. The
// nesting a decrypt path accepts is checked on the encoded header.
const maxAppMetadataDepth = 256

// metadataError reports a metadata value that cannot be written. As it returns
// through the containers that hold the value, each adds its key or index to
// path.
type metadataError struct {
	path string
	msg  string
}

func (e *metadataError) Error() string {
	if e.path == "" {
		return e.msg
	}
	return e.path + ": " + e.msg
}

// under puts segment, the key or index of the enclosing container, in front
// of the path.
func (e *metadataError) under(segment string) *metadataError {
	switch {
	case e.path == "":
		e.path = segment
	case e.path[0] == '[':
		e.path = segment + e.path
	default:
		e.path = segment + "." + e.path
	}
	return e
}

// normalizeAppMetadata returns m in the form a decoded envelope holds
// application metadata in: scalars as [appMetadataScalar] returns them,
// []byte, []any and map[any]any. A value of any other type fails with
// [ErrInvalidAppMetadata], naming where it is. A nil []byte, []any or map
// becomes an empty one. The result shares no map or []any with m.
func normalizeAppMetadata(m map[string]any) (map[any]any, error) {
	out, err := normalizeStringMap(m, 1)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidAppMetadata, err)
	}
	return out, nil
}

// normalizeMetadataValue normalizes one value. depth counts the containers
// that enclose it, the metadata map included.
func normalizeMetadataValue(v any, depth int) (any, *metadataError) {
	if s, ok := appMetadataScalar(v); ok {
		return s, nil
	}
	if b, ok := v.([]byte); ok {
		if b == nil {
			return []byte{}, nil
		}
		return b, nil
	}
	if depth >= maxAppMetadataDepth {
		return nil, &metadataError{msg: fmt.Sprintf("nested more than %d levels deep", maxAppMetadataDepth)}
	}
	switch x := v.(type) {
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			n, err := normalizeMetadataValue(e, depth+1)
			if err != nil {
				return nil, err.under("[" + strconv.Itoa(i) + "]")
			}
			out[i] = n
		}
		return out, nil
	case map[string]any:
		return normalizeStringMap(x, depth+1)
	case map[any]any:
		return normalizeAnyMap(x, depth+1)
	}
	return nil, &metadataError{msg: fmt.Sprintf("a %T is not supported", v)}
}

// normalizeStringMap normalizes the values of m, a map at the given depth.
func normalizeStringMap(m map[string]any, depth int) (map[any]any, *metadataError) {
	out := make(map[any]any, len(m))
	for k, v := range m {
		n, err := normalizeMetadataValue(v, depth)
		if err != nil {
			return nil, err.under(k)
		}
		out[k] = n
	}
	return out, nil
}

// normalizeAnyMap normalizes the keys and values of m, a map at the given
// depth. A key must be a string or an integer, and no two keys may normalize
// to the same one.
func normalizeAnyMap(m map[any]any, depth int) (map[any]any, *metadataError) {
	out := make(map[any]any, len(m))
	for k, v := range m {
		key, ok := appMetadataScalar(k)
		switch key.(type) {
		case string, int64, uint64:
		default:
			ok = false
		}
		if !ok {
			return nil, &metadataError{msg: fmt.Sprintf("a %T map key is not supported", k)}
		}
		if _, dup := out[key]; dup {
			return nil, &metadataError{msg: fmt.Sprintf("map key %v appears more than once", key)}
		}
		n, err := normalizeMetadataValue(v, depth)
		if err != nil {
			return nil, err.under(fmt.Sprint(key))
		}
		out[key] = n
	}
	return out, nil
}

// appMetadataScalar returns v in its decoded form when v is a scalar that
// application metadata may hold, and reports whether it is. A string, a bool
// and nil are returned as they are; an integer of any built-in type is
// returned as an int64, or as a uint64 when it is above math.MaxInt64.
func appMetadataScalar(v any) (any, bool) {
	switch x := v.(type) {
	case nil, bool, string, int64:
		return x, true
	case int:
		return int64(x), true
	case int8:
		return int64(x), true
	case int16:
		return int64(x), true
	case int32:
		return int64(x), true
	case uint8:
		return int64(x), true
	case uint16:
		return int64(x), true
	case uint32:
		return int64(x), true
	case uint:
		return unsignedScalar(uint64(x)), true
	case uint64:
		return unsignedScalar(x), true
	}
	return nil, false
}

// unsignedScalar returns u as an int64, or unchanged when it does not fit one.
func unsignedScalar(u uint64) any {
	if u > math.MaxInt64 {
		return u
	}
	return int64(u)
}
