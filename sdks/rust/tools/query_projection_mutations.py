"""Query-table guard families for the existing disposable Rust mutation runner.

Mutations preserve real primitives. Repeated source/output guards are changed
as one named property; equivalent single-guard deletions are not counted.
"""
from pathlib import Path
MAIN="src/query_projection.rs"
CORPUS="tests/query_projection_corpus.rs"
def function(source,signature):
 at=source.index(signature);start=source.index("{",at);depth=0
 for end in range(start,len(source)):
  if source[end]=="{":depth+=1
  elif source[end]=="}":
   depth-=1
   if depth==0:return source[at:end+1]
 raise AssertionError(signature)
def mutations(crate:Path):
 source=(crate/MAIN).read_text();rows=[]
 def add(name,old,new,path=MAIN):
  assert old!=new and (crate/path).read_text().count(old)==1,name
  rows.append(("query-"+name,path,old,new))
 def replace(name,old,new):add(name,old,new)
 def family(name,changes):
  mutant=source
  for old,new,count in changes:
   assert mutant.count(old)==count,(name,old,mutant.count(old),count)
   mutant=mutant.replace(old,new)
  add(name,source,mutant)
 replace("float-kind",'Ok(V::Float(*v))','if v.fract()==0.0 {Ok(V::Int(*v as i64))}else{Ok(V::Float(*v))}')
 old=function(source,"fn value(&mut self")
 before='''                self.text(v, depth)
            }
            SourceValue::List''';assert old.count(before)==1
 add("enum-schema-name",old,old.replace(before,'''                self.text(&v.to_lowercase(), depth)
            }
            SourceValue::List'''))
 add("enum-name-nonempty",old,old.replace('if v.is_empty() {','if false {'))
 replace("selection-normalization",'let selections = V::Array(ordered(selections, true, bounds)?);','let selections = V::Array(selections);')
 replace("selection-dedup",'ordered(selections, true, bounds)?','ordered(selections, false, bounds)?')
 replace("boolean-child-duplicates",'ordered(out, false, self.bounds)?','ordered(out, true, self.bounds)?')
 replace("in-set-duplicates",'ordered(out, true, self.bounds)?','ordered(out, false, self.bounds)?')
 replace("unordered-sort",'    keyed.sort_by(|a, b| a.0.cmp(&b.0));','    keyed.reverse();')
 replace("utf8-byte-order",'a.0.cmp(&b.0)','std::str::from_utf8(&a.0).unwrap().encode_utf16().cmp(std::str::from_utf8(&b.0).unwrap().encode_utf16())')
 replace("typed-set-keys",'keyed.push((typed_bytes(&value, bounds)?, value));','keyed.push((crate::jcs::jcs_encode(&value, bounds)?, value));')
 replace("sort-precedence",'    let sort = V::Array(sort);','    sort.sort_by_cached_key(|v| typed_bytes(v, bounds).unwrap());\n    let sort = V::Array(sort);')
 for name,default in [("resource",'V::String("omitted".into())'),("field",'V::String("omitted".into())'),("arguments",'V::Object(vec![])'),("filter",'V::Array(vec![V::String("true".into())])'),("selections",'V::Array(vec![])'),("sort",'V::Array(vec![])'),("page",'{let _=object(page);V::Object(vec![])}')]:
  old='("'+name+'".into(), '+('object(page)'if name=='page'else name)+')'
  replace("bind-"+name,old,'("'+name+'".into(), '+default+')')
 replace("page-integer-tag",'!matches!(value,V::Int(n)if *n>=0)','false')
 family("negative-page",[("if value < 0 {","if false {",1),('V::Int(n)if *n>=0','V::Int(_)',1)])
 family("null-predicate-spelling",[('matches!(op.as_str(), "eq" | "ne") && matches!(a[2], V::Null)','false',1),('matches!(op, "eq" | "ne") && matches!(value, SourceValue::Null)','false',1)])
 family("nonempty-boolean-children",[('children.is_empty()','false',2)])
 family("nonempty-in-set",[('values.is_empty()','false',2)])
 family("nonempty-path",[('path.is_empty() || ','false || ',2)])
 family("path-segment-count",[('path.len() as u64 > bounds.path_segments()','false',1),('path.len() as u64 > self.bounds.path_segments()','false',1)])
 family("nonempty-path-segment",[('!s.is_empty()&&','true&&',1),('if part.is_empty() {','if false {',1)])
 replace("path-values-not-object-keys",'s.len()as u64<=bounds.string_bytes()','s.len()as u64<=bounds.key_bytes()')
 old=function(source,'fn members(&mut self')
 new=old.replace('''            if !seen.insert(k) {
                return Err(Invalid);
            }''','''            seen.insert(k);''').replace('        Ok(object(out))','        out.dedup_by(|a,b|a.0==b.0);\n        Ok(object(out))')
 add("source-duplicate-members",old,new)
 replace("closed-output",'m.len() != 7 || !m.iter().all(|(k, _)| FIELDS.contains(&k.as_str()))','false')
 replace("filter-constant-arity",'"true" | "false" if a.len() == 1','"true" | "false"')
 old=function(source,'fn validate_filter(');add("filter-operator",old,old.replace('_ => Err(Invalid),','_ => Ok(()),'))
 old=function(source,'pub fn decode(')
 new=old.replace('''    if crate::jcs::jcs_encode(&wire, bounds)? != raw {
        return Err(Invalid);
    }''','''    let _=crate::jcs::jcs_encode(&wire,bounds)?;''').replace('''    if output_wire(&value, bounds)? != raw {
        return Err(Invalid);
    }''','''    let _=output_wire(&value,bounds)?;''')
 add("canonical-received-bytes",old,new)
 old=function(source,'fn inverse(')
 start=old.index('        ("float", V::Int(n)) => {');end=old.index('        ("float", V::Float(f))',start)
 add("inverse-integral-float",old,old[:start]+'        ("float", V::Int(_)) => return Err(Invalid),\n'+old[end:])
 family("inverse-integer-lexeme",[('''        ("boolean", V::Bool(b)) => V::Bool(*b),''','''        ("boolean", V::Bool(b)) => V::Bool(*b),
        ("integer",V::Float(f)) => V::Int(*f as i64),''',1),('''    if output_wire(&value, bounds)? != raw {
        return Err(Invalid);
    }''','''    let _=output_wire(&value,bounds)?;''',1)])
 old=function(source,'fn inverse(')
 assert old.count('_ => return Err(Invalid),')==1
 new=source.replace(old,old.replace('_ => return Err(Invalid),','_ => V::Null,')).replace('    if output_wire(&value, bounds)? != raw {\n        return Err(Invalid);\n    }','    let _=output_wire(&value,bounds)?;')
 add("inverse-closed-tags",source,new)
 replace("artifact-byte-bound",' || wire.len() as u64 > bounds.artifact_bytes()','')
 replace("canonical-readback-bounds",'    let _ = crate::json::json_decode(&wire, bounds)?;','    let _ = &wire;')
 replace("project-independent-of-artifact",'let _ = projected_wire(&value, bounds)?;','let _ = output_wire(&value, bounds)?;')
 replace("minimum-P-tightening",'canonical_request_preimage("q", value, bounds)?','canonical_request_preimage("q", value, &Bounds::maximum())?')
 old=function(source,'fn typed_bytes(')
 new=old.replace('canonical_request_preimage("q", value, bounds)?','canonical_request_preimage(&"q".repeat(128), value, bounds)?').replace('.strip_prefix(b"[\\\"q\\\",")','.strip_prefix(format!("[\\\"{}\\\",", "q".repeat(128)).as_bytes())')
 add("minimum-P-not-real-operation",old,new)
 loader=(crate/CORPUS).read_text()
 add("restore-nonfinite",'"nan" => f64::NAN','"nan" => 0.0',CORPUS)
 old='''                    if !value.is_f64() {'''
 assert loader.count(old)==1
 add("source-float-not-inferred",old,'                    if false {',CORPUS)
 add("configured-major",'bap::v2::request_digest','bap::request_digest',CORPUS)
 assert len({n for n,*_ in rows})==len(rows)
 return rows
