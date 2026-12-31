package verifier

import (
	"sort"
	"unicode/utf8"
)

// ProjectQuery projects one already coerced, schema-defaulted client query,
// before server policy. It neither parses a query language nor grants authority.
// Success does not promise artifact success under the same independent bounds.
// The exact source has seven Obj members: resource, field, arguments, filter,
// selections, sort, page. Arguments and filter literals carry closed descriptors:
// ["null"], ["boolean",Bool], ["integer",Int], ["float",Float],
// ["string",Str], ["enumeration",nonempty Str], ["list",Arr(descriptors)],
// ["object",Obj(descriptors)]. Source Float is native Float only; any engine
// materialization happens in its real adapter. Artifact inversion alone accepts Int.
func ProjectQuery(normalizedQuery Value, bounds *Bounds) (out Value, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	nodes := 0
	// Budget the complete semantic source before conversion or sorting. DTO
	// wrappers and labels are grammar; ordinary paths and values remain data.
	if err != nil || !queryProjectionSourceShape(normalizedQuery, b, 1, &nodes) {
		return nil, ErrInvalid
	}
	projected, err := queryProjectionQuery(normalizedQuery, b, true)
	if err != nil {
		return nil, ErrInvalid
	}
	if err = queryProjectionMinimum(projected, b); err != nil {
		return nil, ErrInvalid
	}
	return projected, nil
}

// This prewalk only counts source structure; the existing conversion/filter
// owner retains all kind, scalar, name, duplicate and exact-grammar validation.
// Ordinary JSON contexts reuse the native shape walker. Only descriptor-bearing
// positions strip DTO wrappers, so a path segment named "integer" stays a string.
func queryProjectionSourceShape(value Value, b Bounds, depth int, nodes *int) bool {
	members, ok := value.(Obj)
	if !ok || !queryProjectionSourceContainer(len(members), b.ObjectMembers, b, depth, nodes) {
		return false
	}
	for _, member := range members {
		switch member.Key {
		case "arguments":
			if !queryProjectionSourceMembers(member.Val, b, depth+1, nodes) {
				return false
			}
		case "filter":
			if !queryProjectionSourceFilter(member.Val, b, depth+1, nodes) {
				return false
			}
		default:
			if !requestProjectionShape(member.Val, b, depth+1, nodes) {
				return false
			}
		}
	}
	return true
}
func queryProjectionSourceContainer(length, maximum int, b Bounds, depth int, nodes *int) bool {
	*nodes += 1
	return *nodes <= b.TotalNodes && depth <= b.Depth && length <= maximum
}
func queryProjectionSourceMembers(value Value, b Bounds, depth int, nodes *int) bool {
	members, ok := value.(Obj)
	if !ok || !queryProjectionSourceContainer(len(members), b.ObjectMembers, b, depth, nodes) {
		return false
	}
	for _, member := range members {
		if !queryProjectionSourceValue(member.Val, b, depth+1, nodes) {
			return false
		}
	}
	return true
}
func queryProjectionSourceValue(value Value, b Bounds, depth int, nodes *int) bool {
	token, ok := value.(Arr)
	if !ok || len(token) == 0 {
		return false
	}
	tag, ok := token[0].(Str)
	if !ok || (tag == Str("null") && len(token) != 1) || (tag != Str("null") && len(token) != 2) {
		return false
	}
	switch tag {
	case Str("list"):
		return queryProjectionSourceArray(token[1], b, depth, nodes, false)
	case Str("object"):
		return queryProjectionSourceMembers(token[1], b, depth, nodes)
	default:
		// Scalar payload types and source-only kind rules remain conversion-owned.
		*nodes += 1
		return *nodes <= b.TotalNodes
	}
}
func queryProjectionSourceArray(value Value, b Bounds, depth int, nodes *int, filters bool) bool {
	values, ok := value.(Arr)
	if !ok || !queryProjectionSourceContainer(len(values), b.ArrayItems, b, depth, nodes) {
		return false
	}
	for _, item := range values {
		if filters {
			if !queryProjectionSourceFilter(item, b, depth+1, nodes) {
				return false
			}
		} else if !queryProjectionSourceValue(item, b, depth+1, nodes) {
			return false
		}
	}
	return true
}
func queryProjectionSourceFilter(value Value, b Bounds, depth int, nodes *int) bool {
	parts, ok := value.(Arr)
	if !ok || !queryProjectionSourceContainer(len(parts), b.ArrayItems, b, depth, nodes) || len(parts) == 0 {
		return false
	}
	operator, ok := parts[0].(Str)
	if !ok {
		return false
	}
	for index, item := range parts {
		switch {
		case index == 1 && (operator == Str("and") || operator == Str("or")):
			if !queryProjectionSourceArray(item, b, depth+1, nodes, true) {
				return false
			}
		case index == 1 && operator == Str("not"):
			if !queryProjectionSourceFilter(item, b, depth+1, nodes) {
				return false
			}
		case index == 2 && operator == Str("in"):
			if !queryProjectionSourceArray(item, b, depth+1, nodes, false) {
				return false
			}
		case index == 2 && (operator == Str("eq") || operator == Str("ne") || operator == Str("lt") || operator == Str("lte") || operator == Str("gt") || operator == Str("gte")):
			if !queryProjectionSourceValue(item, b, depth+1, nodes) {
				return false
			}
		default:
			if !requestProjectionShape(item, b, depth+1, nodes) {
				return false
			}
		}
	}
	return true
}

// QueryArtifact encodes a canonical seven-field projected Value as the existing
// recursive typed form. Output grammar is strict: this function does not repair
// unordered selections, unordered filters, duplicate set entries, or bad shapes.
// Its immutable format identity is io.bounded-authority/query-projection.
// The host binds this Value using its configured operation and major-2
// RequestDigest; that call separately checks the operation's request wrapper.
func QueryArtifact(projected Value, bounds *Bounds) (out []byte, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || !queryProjectionBounded(projected, b) {
		return nil, ErrInvalid
	}
	checked, err := queryProjectionQuery(projected, b, false)
	if err != nil {
		return nil, ErrInvalid
	}
	return queryProjectionEncode(checked, b)
}

// DecodeQueryArtifact requires original canonical bytes, exact typed token
// kinds/arities, and the complete normalized-query output grammar. A float tag
// reconstructs Float even when its canonical payload lexeme is an Int. Returned
// arguments carry no verification, trust, replay, execution, or policy decision.
func DecodeQueryArtifact(raw []byte, bounds *Bounds) (out Value, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || len(raw) > b.ArtifactBytes {
		return nil, ErrInvalid
	}
	tree, err := JsonDecode(raw, &b)
	if err != nil {
		return nil, ErrInvalid
	}
	canonical, err := JcsEncode(tree, &b)
	if err != nil || string(raw) != string(canonical) {
		return nil, ErrInvalid
	}
	projected, err := queryProjectionValue(tree, b, false)
	if err != nil || !queryProjectionBounded(projected, b) {
		return nil, ErrInvalid
	}
	checked, err := queryProjectionQuery(projected, b, false)
	if err != nil {
		return nil, ErrInvalid
	}
	again, err := queryProjectionEncode(checked, b)
	if err != nil || string(raw) != string(again) {
		return nil, ErrInvalid
	}
	return checked, nil
}

// Bound already projected caller values before typedProjection. The inherited
// JCS owner validates scalars, duplicate names, and raw byte cost here. Source
// descriptors instead use shape, closed grammar, and the minimum P owner.
func queryProjectionBounded(value Value, b Bounds) bool {
	nodes := 0
	if !requestProjectionShape(value, b, 1, &nodes) {
		return false
	}
	_, err := JcsEncode(value, &b)
	return err == nil
}

// Pure projection needs grammar and minimum P capacity only. Artifact-only
// byte ceilings and lexical readback must not narrow the projected value domain.
func queryProjectionMinimum(projected Value, b Bounds) error {
	if _, err := canonicalRequestBytes("q", projected, b); err != nil {
		return ErrInvalid
	}
	return nil
}

func queryProjectionEncode(projected Value, b Bounds) ([]byte, error) {
	if err := queryProjectionMinimum(projected, b); err != nil {
		return nil, ErrInvalid
	}
	// Callers have bounded the raw Value. This is the independent transformed-tree
	// check, using the inherited tag owner, never a raw-JCS-only substitute.
	raw, err := JcsEncode(typedProjection(projected), &b)
	if err != nil || len(raw) > b.JSONBytes || len(raw) > b.ArtifactBytes {
		return nil, ErrInvalid
	}
	// The inverse must accept our canonical rendering under the same bounds.
	// In particular, canonical float expansion can exceed NumberLexemeBytes even
	// though the caller's Float and the transformed JCS tree were in bounds.
	if _, err = JsonDecode(raw, &b); err != nil {
		return nil, ErrInvalid
	}
	return raw, nil
}

func queryProjectionQuery(value Value, b Bounds, source bool) (Value, error) {
	object, ok := value.(Obj)
	if !ok || len(object) != 7 {
		return nil, ErrInvalid
	}
	fields := make(map[string]Value, 7)
	for _, m := range object {
		switch m.Key {
		case "resource", "field", "arguments", "filter", "selections", "sort", "page":
		default:
			return nil, ErrInvalid
		}
		if _, dup := fields[m.Key]; dup {
			return nil, ErrInvalid
		}
		fields[m.Key] = m.Val
	}
	resource, rok := fields["resource"].(Str)
	field, fok := fields["field"].(Str)
	if !rok || !fok || len(resource) == 0 || len(field) == 0 {
		return nil, ErrInvalid
	}
	arguments, ok := fields["arguments"].(Obj)
	if !ok {
		return nil, ErrInvalid
	}
	if source {
		converted := make(Obj, len(arguments))
		for i, m := range arguments {
			v, err := queryProjectionValue(m.Val, b, true)
			if err != nil {
				return nil, ErrInvalid
			}
			converted[i] = Member{Key: m.Key, Val: v}
		}
		arguments = converted
	}
	filter, err := queryProjectionFilter(fields["filter"], b, source)
	if err != nil {
		return nil, ErrInvalid
	}
	selections, ok := fields["selections"].(Arr)
	if !ok {
		return nil, ErrInvalid
	}
	for _, path := range selections {
		if !queryProjectionPath(path, b) {
			return nil, ErrInvalid
		}
	}
	selections, err = queryProjectionOrder(selections, b, true, !source)
	if err != nil {
		return nil, ErrInvalid
	}
	sorting, err := queryProjectionSort(fields["sort"], b)
	if err != nil {
		return nil, ErrInvalid
	}
	page, ok := fields["page"].(Obj)
	if !ok {
		return nil, ErrInvalid
	}
	for _, member := range page {
		if member.Key != "limit" && member.Key != "offset" {
			return nil, ErrInvalid
		}
		n, ok := member.Val.(Int)
		if !ok || n < 0 {
			return nil, ErrInvalid
		}
	}
	return Obj{
		{Key: "resource", Val: resource}, {Key: "field", Val: field},
		{Key: "arguments", Val: arguments}, {Key: "filter", Val: filter},
		{Key: "selections", Val: selections}, {Key: "sort", Val: sorting}, {Key: "page", Val: page},
	}, nil
}

// One scalar/container owner handles source descriptors and artifact inversion.
// The only source-specific tokens are enumeration and list; artifact array is
// accepted only when inverting the exact recursive typed representation.
func queryProjectionValue(value Value, b Bounds, source bool) (Value, error) {
	token, ok := value.(Arr)
	if !ok || len(token) == 0 {
		return nil, ErrInvalid
	}
	tag, ok := token[0].(Str)
	if !ok {
		return nil, ErrInvalid
	}
	if tag == Str("null") {
		if len(token) != 1 {
			return nil, ErrInvalid
		}
		return Null{}, nil
	}
	if len(token) != 2 {
		return nil, ErrInvalid
	}
	switch tag {
	case Str("boolean"):
		if v, ok := token[1].(Bool); ok {
			return v, nil
		}
	case Str("integer"):
		if v, ok := token[1].(Int); ok {
			return v, nil
		}
	case Str("float"):
		switch v := token[1].(type) {
		case Int:
			if source {
				return nil, ErrInvalid
			}
			if v > Int(b.FloatMagnitude) || v < Int(-b.FloatMagnitude) {
				return nil, ErrInvalid
			}
			return Float(v), nil
		case Float:
			return v, nil
		}
	case Str("string"):
		if v, ok := token[1].(Str); ok {
			return v, nil
		}
	case Str("enumeration"):
		if !source {
			return nil, ErrInvalid
		}
		if v, ok := token[1].(Str); ok && len(v) > 0 {
			return v, nil
		}
	case Str("list"), Str("array"):
		if (source && tag != Str("list")) || (!source && tag != Str("array")) {
			return nil, ErrInvalid
		}
		items, ok := token[1].(Arr)
		if !ok {
			return nil, ErrInvalid
		}
		out := make(Arr, len(items))
		for i, item := range items {
			v, err := queryProjectionValue(item, b, source)
			if err != nil {
				return nil, ErrInvalid
			}
			out[i] = v
		}
		return out, nil
	case Str("object"):
		members, ok := token[1].(Obj)
		if !ok {
			return nil, ErrInvalid
		}
		out := make(Obj, len(members))
		for i, m := range members {
			v, err := queryProjectionValue(m.Val, b, source)
			if err != nil {
				return nil, ErrInvalid
			}
			out[i] = Member{Key: m.Key, Val: v}
		}
		return out, nil
	}
	return nil, ErrInvalid
}

func queryProjectionPath(value Value, b Bounds) bool {
	segments, ok := value.(Arr)
	if !ok || len(segments) == 0 || len(segments) > b.PathSegments {
		return false
	}
	for _, segment := range segments {
		s, ok := segment.(Str)
		if !ok || len(s) == 0 || len(s) > b.StringBytes || !utf8.ValidString(string(s)) {
			return false
		}
	}
	return true
}

func queryProjectionSort(value Value, b Bounds) (Value, error) {
	pairs, ok := value.(Arr)
	if !ok {
		return nil, ErrInvalid
	}
	seen := make(map[string]struct{}, len(pairs))
	for _, value := range pairs {
		pair, ok := value.(Arr)
		if !ok || len(pair) != 2 || !queryProjectionPath(pair[0], b) {
			return nil, ErrInvalid
		}
		if pair[1] != Str("asc") && pair[1] != Str("desc") {
			return nil, ErrInvalid
		}
		path, err := JcsEncode(typedProjection(pair[0]), &b)
		if err != nil {
			return nil, ErrInvalid
		}
		key := string(path)
		if _, duplicate := seen[key]; duplicate {
			return nil, ErrInvalid
		}
		seen[key] = struct{}{}
	}
	// No sorting here: sort-pair order is precedence, not a set.
	return pairs, nil
}

func queryProjectionFilter(value Value, b Bounds, source bool) (Value, error) {
	node, ok := value.(Arr)
	if !ok || len(node) == 0 {
		return nil, ErrInvalid
	}
	operator, ok := node[0].(Str)
	if !ok {
		return nil, ErrInvalid
	}
	switch operator {
	case Str("true"), Str("false"):
		if len(node) != 1 {
			return nil, ErrInvalid
		}
		return Arr{operator}, nil
	case Str("and"), Str("or"):
		if len(node) != 2 {
			return nil, ErrInvalid
		}
		children, ok := node[1].(Arr)
		if !ok || len(children) == 0 {
			return nil, ErrInvalid
		}
		out := make(Arr, len(children))
		for i, child := range children {
			v, err := queryProjectionFilter(child, b, source)
			if err != nil {
				return nil, ErrInvalid
			}
			out[i] = v
		}
		ordered, err := queryProjectionOrder(out, b, false, !source)
		if err != nil {
			return nil, ErrInvalid
		}
		return Arr{operator, ordered}, nil
	case Str("not"):
		if len(node) != 2 {
			return nil, ErrInvalid
		}
		child, err := queryProjectionFilter(node[1], b, source)
		if err != nil {
			return nil, ErrInvalid
		}
		return Arr{operator, child}, nil
	case Str("is_null"):
		if len(node) != 2 || !queryProjectionPath(node[1], b) {
			return nil, ErrInvalid
		}
		return Arr{operator, node[1]}, nil
	case Str("eq"), Str("ne"), Str("lt"), Str("lte"), Str("gt"), Str("gte"):
		if len(node) != 3 || !queryProjectionPath(node[1], b) {
			return nil, ErrInvalid
		}
		operand := node[2]
		if source {
			var err error
			operand, err = queryProjectionValue(operand, b, true)
			if err != nil {
				return nil, ErrInvalid
			}
		}
		if _, isNull := operand.(Null); isNull && (operator == Str("eq") || operator == Str("ne")) {
			return nil, ErrInvalid
		}
		return Arr{operator, node[1], operand}, nil
	case Str("in"):
		if len(node) != 3 || !queryProjectionPath(node[1], b) {
			return nil, ErrInvalid
		}
		values, ok := node[2].(Arr)
		if !ok || len(values) == 0 {
			return nil, ErrInvalid
		}
		out := make(Arr, len(values))
		for i, item := range values {
			if source {
				var err error
				item, err = queryProjectionValue(item, b, true)
				if err != nil {
					return nil, ErrInvalid
				}
			}
			if _, isNull := item.(Null); isNull {
				return nil, ErrInvalid
			}
			out[i] = item
		}
		ordered, err := queryProjectionOrder(out, b, true, !source)
		if err != nil {
			return nil, ErrInvalid
		}
		return Arr{operator, node[1], ordered}, nil
	}
	return nil, ErrInvalid
}

type queryProjectionKeyed struct {
	value     Value
	canonical string
}

// Cache each child's typed canonical bytes once before O(k log k) comparisons.
// This uses unsigned bytewise UTF-8 order, deliberately not JCS UTF-16 key order.
// Strict output mode verifies sortedness/uniqueness without rewriting the value.
func queryProjectionOrder(values Arr, b Bounds, deduplicate, strict bool) (Arr, error) {
	keyed := make([]queryProjectionKeyed, len(values))
	original := make([]string, len(values))
	for i, value := range values {
		raw, err := JcsEncode(typedProjection(value), &b)
		if err != nil {
			return nil, ErrInvalid
		}
		key := string(raw)
		keyed[i] = queryProjectionKeyed{value: value, canonical: key}
		original[i] = key
	}
	sort.SliceStable(keyed, func(i, j int) bool { return keyed[i].canonical < keyed[j].canonical })
	out := make(Arr, 0, len(values))
	var previous string
	for _, item := range keyed {
		if deduplicate && previous != "" && previous == item.canonical {
			continue
		}
		if strict && (len(out) >= len(original) || original[len(out)] != item.canonical) {
			return nil, ErrInvalid
		}
		out = append(out, item.value)
		previous = item.canonical
	}
	if strict && len(out) != len(values) {
		return nil, ErrInvalid
	}
	return out, nil
}
