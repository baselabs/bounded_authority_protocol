"""Tool-call guard mutations and real-hash observation for the native fixture.

Imported only by the existing disposable mutation runner. This module never
modifies the primary crate or substitutes a backend.
"""
from pathlib import Path
import re
SCHEMA="src/tool_call_artifact/schema.rs"
MAIN="src/tool_call_artifact.rs"
NAMES=["call_tool_request_params","request_meta_object","client_capabilities","input_responses","input_response","create_message_result","list_roots_result","elicit_result","json_object","json_value","implementation","icon","logging_level","progress_token","meta_object","text_content","image_content","audio_content","tool_use_content","tool_result_content","sampling_message_content_block","role","root","annotations","content_block","resource_link","embedded_resource","text_resource_contents","blob_resource_contents"]
def function(source,name):
 match=re.search(r"(?m)^(?:pub(?:\(super\)|\(crate\))? )?fn "+re.escape(name)+r"\b",source);assert match,name
 start=source.index("{",match.start());depth=0
 for end in range(start,len(source)):
  if source[end]=="{":depth+=1
  elif source[end]=="}":
   depth-=1
   if depth==0:return source[match.start():end+1],start-match.start()
 raise AssertionError("function boundary "+name)
def mutations(crate:Path):
 schema=(crate/SCHEMA).read_text();main=(crate/MAIN).read_text();rows=[]
 def add(name,path,old,new):
  assert old!=new and (crate/path).read_text().count(old)==1,(name,path)
  rows.append((name,path,old,new))
 def body(name,new,label=None):
  old,start=function(schema,name);add(label or "tool-schema-"+name,SCHEMA,old,old[:start]+new)
 for name in NAMES:
  old,start=function(schema,name);add("tool-schema-"+name,SCHEMA,old,old[:start]+"{ true }")
 # Each field assertion is independently removed inside its unique owning
 # function, rather than relying solely on a whole-definition bypass.
 property_count=0
 for name in NAMES+["elicitation_capability","sampling_capability","media_content","common_meta","content_common"]:
  old,_=function(schema,name)
  for n,match in enumerate(re.finditer(r'\b(required|optional)\(\s*m,\s*("[^"]+"|[A-Z_]+),\s*[a-z_]+\s*\)',old)):
   field=match[2].strip('"').lower()
   property_count+=1
   # Exact operation/revision String equality in validate_params already
   # implies presence and String type. These deletions cannot change input
   # acceptance; mutate the stronger binding owners instead.
   if (name,field) in {("call_tool_request_params","name"),("request_meta_object","version_key")}:
    continue
   add("tool-field-"+name+"-"+field+"-"+str(n),SCHEMA,old,old[:match.start()]+"true"+old[match.end():])
 assert property_count==65,property_count
 body("integer","{ matches!(v,V::Int(_)) }","tool-schema-mathematical-integer")
 for name in ["role","logging_level","elicit_action","theme"]:body(name,"{ string(v) }","tool-enum-"+name)
 body("input_response","{ (create_message_result(v) as u8 + list_roots_result(v) as u8 + elicit_result(v) as u8)==1 }","tool-anyof-input-response")
 body("resource_contents","{ (text_resource_contents(v) as u8 + blob_resource_contents(v) as u8)==1 }","tool-anyof-resource-contents")
 body("priority","{ number(v).is_some_and(|n|n>=0.0) }","tool-priority-upper")
 body("priority","{ number(v).is_some_and(|n|n<=1.0) }","tool-priority-lower")
 opens={
 "client_capabilities":["elicitation","sampling","roots","experimental","extensions"],
 "implementation":["name","version","description","title","websiteUrl","icons"],
 "icon":["src","mimeType","sizes","theme"],
 "create_message_result":["_meta","role","model","content","stopReason"],
 "list_roots_result":["roots"],
 "elicit_result":["action","content"],
 "text_content":["type","text","_meta","annotations"],
 "image_content":["type","data","mimeType","_meta","annotations"],
 "audio_content":["type","data","mimeType","_meta","annotations"],
 "tool_use_content":["type","id","name","input","_meta"],
 "tool_result_content":["type","toolUseId","content","_meta","isError","structuredContent"],
 "root":["uri","name","_meta"],
 "annotations":["audience","priority","lastModified"],
 "resource_link":["type","name","uri","_meta","annotations","description","title","icons","mimeType","size"],
 "embedded_resource":["type","resource","_meta","annotations"],
 "text_resource_contents":["uri","text","_meta","mimeType"],
 "blob_resource_contents":["uri","blob","_meta","mimeType"],
 }
 for name,keys in opens.items():
  old,start=function(schema,name);allowed="["+",".join('"'+k+'"'for k in keys)+"]"
  condition="object(v).is_some_and(|m|m.iter().all(|(k,_)|"+allowed+".contains(&k.as_str())))"
  add("tool-open-"+name,SCHEMA,old,old[:start]+"{ "+condition+" && "+old[start:]+" }")
 body("meta_object","{ object(v).is_some_and(|m|m.is_empty()) }","tool-open-meta-object")
 for needle,replacement,label in [
  ('crate::v1::scan_compact(s.as_bytes(), bounds)?;','let _ = (s, bounds);',"carrier-scan"),
  ('s.starts_with("file://")','true',"root-file-prefix"),
  ('b[0].is_ascii_alphabetic()','b[0].is_ascii_alphanumeric()',"prefix-leading-letter"),
  (".split('.').nth(1)",".split('.').nth(2)","reserved-second-label"),
 ]:add("tool-"+label,SCHEMA,needle,replacement)
 prepare,_=function(main,"prepare")
 # Move the same real digest call; valid digests and one-init control stay
 # unchanged. Only refused-input hashing becomes observable.
 digest="    let digest = artifact_digest(&artifact, bounds)?;\n"
 ijson='    if !ijson_strings(&frame) {\n        return Err(Invalid);\n    }\n'
 assert prepare.count(digest)==1 and prepare.count(ijson)==1
 add("tool-hash-before-ijson",MAIN,prepare,prepare.replace(ijson,"").replace(digest,digest+ijson))
 begin=prepare.index("    for path in &context.required_capabilities {")
 end=prepare.index("    let dispatch =",begin)
 paths=prepare[begin:end]
 add("tool-required-capability",MAIN,prepare,prepare.replace(paths,""))
 add("tool-hash-before-capability",MAIN,prepare,prepare.replace(paths,"").replace(digest,digest+paths))
 add("tool-capability-null-is-present",MAIN,prepare,prepare.replace("// Presence is checked", 'if matches!(current,JsonValue::Null|JsonValue::Bool(false)){return Err(Invalid);}\n        // Presence is checked'))
 preflight="    let _ = crate::digest::canonical_request_preimage(&context.operation, &cast_arguments, bounds)?;\n"
 assert prepare.count(preflight)==1
 add("tool-typed-preflight",MAIN,prepare,prepare.replace(preflight,""))
 add("tool-hash-before-typed-preflight",MAIN,prepare,prepare.replace(preflight,"").replace(digest,digest+preflight))
 readback="    let dispatch_parameters = crate::json::json_decode(&artifact, bounds)?;\n"
 assert prepare.count(readback)==1
 add("tool-hash-before-canonical-readback",MAIN,prepare,prepare.replace(digest,"").replace(readback,digest+readback))
 add("tool-canonical-readback-bounds",MAIN,readback,'    let dispatch_parameters = crate::json::json_decode(&artifact, &Bounds::maximum())?;\n')
 add("tool-original-argument-tags",MAIN,'let canonical = schema::object(&dispatch_parameters).ok_or(Invalid)?;', 'let canonical = original;')
 for key in ["inputResponses","requestState"]:
  old='.filter(|(name, _)| name != "_meta")'
  add("tool-cover-"+key,MAIN,old,'.filter(|(name, _)| name != "_meta" && name != "'+key+'")')
 for old,new,label in [
  ("context.artifact_format != FORMAT","false","format"),
  ("OVERRIDE_META.contains(&key.as_str())","false","configured-override"),
  ("FIXED_META.contains(&key.as_str())","false","configured-fixed"),
  ('key\n                .split_once(\'/\')\n                .is_some_and(|(prefix, _)| prefix.eq_ignore_ascii_case("io.bounded-authority"))',"false","configured-own-namespace"),
  ("schema::reserved_prefix(key)","false","configured-reserved"),
  ("context.transit_metadata_keys.len() > 16","false","transit-count"),
  ("path.is_empty() || path.len() as u64 > bounds.path_segments()","path.len() as u64 > bounds.path_segments()","empty-capability-path"),
 ]:add("tool-"+label,MAIN,old,new)
 # Closed frame/cardinality checks form one property; deleting either
 # redundant conjunct alone is intentionally not counted as a tripwire.
 prefix=prepare[prepare.index("    if object.len()"):prepare.index('        || schema::get(object, "jsonrpc")')]
 add("tool-closed-frame",MAIN,prefix,"    if false\n")
 for needle,new,label in [
  ('Some(JsonValue::String(_) | JsonValue::Int(_))','Some(JsonValue::String(_) | JsonValue::Int(_) | JsonValue::Float(_))',"lexical-rpc-id"),
  ('Some(&JsonValue::String("2.0".into()))','schema::get(object, "jsonrpc")',"jsonrpc-literal"),
  ('Some(&JsonValue::String("tools/call".into()))','schema::get(object, "method")',"method-literal"),
 ]:add("tool-"+label,MAIN,needle,new)
 # Existing raw decoder remains the sole parser. Excluded-metadata controls
 # make these owner mutations nonredundant with JCS output validation.
 add("tool-raw-duplicates","src/json.rs","if members.iter().any(|(k, _)| k == &name)","if false")
 add("tool-raw-byte-limit","src/json.rs","if text.len() as u64 > bounds.json_bytes()","if false")
 add("tool-raw-number-lexeme","src/json.rs","if lexeme.len() as u64 > self.bounds.number_lexeme_bytes()","if false")
 extra_mutations(crate,rows)
 assert len({name for name,*_ in rows})==len(rows)
 return rows

OBSERVER=r'''
#[cfg(test)]
mod tool_call_hash_observer {
    use super::*;
    #[test]
    fn all_corpus_refusals_precede_actual_artifact_hash_initialization() {
        let folder=std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/priv/conformance/application-profiles/tool-call-artifact");
        let metadata:serde_json::Value=serde_json::from_slice(&std::fs::read(folder.join("cases.json")).unwrap()).unwrap();
        let raw=std::fs::read(folder.join("raw-frames.bin")).unwrap();
        let mut good=0;let mut bad=0;
        for row in metadata["cases"].as_array().unwrap() {
            let c=&row["context"];
            let context=ToolCallContext{
                artifact_format:c["artifact_format"].as_str().unwrap().into(),operation:c["operation"].as_str().unwrap().into(),
                required_capabilities:c["required_capabilities"].as_array().unwrap().iter().map(|path|path.as_array().unwrap().iter().map(|v|v.as_str().unwrap().into()).collect()).collect(),
                transit_metadata_keys:c["transit_metadata_keys"].as_array().unwrap().iter().map(|v|v.as_str().unwrap().into()).collect(),
            };
            let overrides=JsonValue::Object(row["bounds"].as_object().unwrap().iter().map(|(k,v)|(k.clone(),JsonValue::Int(v.as_i64().unwrap()))).collect());
            let bounds=Bounds::new(Some(&overrides)).unwrap();
            let start=row["raw_offset"].as_u64().unwrap()as usize;let end=start+row["raw_bytes"].as_u64().unwrap()as usize;
            let before=crate::detached_artifact::tool_call_hash_initializations();
            let result=prepare(&raw[start..end],&context,&bounds);
            let count=crate::detached_artifact::tool_call_hash_initializations()-before;
            if row["expected"]["verdict"]=="valid" {
                assert!(result.is_ok());assert_eq!(count,1,"positive observes one real hash initializer");good+=1;
            } else {
                assert_eq!(result,Err(Invalid));assert_eq!(count,0,"refusal reached real artifact hash initialization: {}",row["id"]);bad+=1;
            }
        }
        assert_eq!((good,bad),(111,634));
        println!("TOOL_CALL_HASH_OBSERVER valid={good} invalid_zero_hash={bad}");
    }
}
'''
def instrument(copy:Path):
 artifact=copy/"src/detached_artifact.rs";text=artifact.read_text()
 anchor="        let mut hash = Sha256::new();"
 assert text.count(anchor)==1
 text=text.replace(anchor,"        #[cfg(test)]\n        TOOL_CALL_HASH_INITIALIZATIONS.with(|n|n.set(n.get()+1));\n"+anchor)
 text+='''
#[cfg(test)]
std::thread_local! {static TOOL_CALL_HASH_INITIALIZATIONS:std::cell::Cell<u64>=std::cell::Cell::new(0);}
#[cfg(test)]
pub(crate) fn tool_call_hash_initializations()->u64{TOOL_CALL_HASH_INITIALIZATIONS.with(|n|n.get())}
'''
 artifact.write_text(text)
 path=copy/MAIN;path.write_text(path.read_text()+OBSERVER)

def extra_mutations(crate,rows):
    schema=(crate/SCHEMA).read_text()
    main=(crate/MAIN).read_text()
    def add(label,path,old,new):
        assert old!=new and (crate/path).read_text().count(old)==1,label
        rows.append(("tool-"+label,path,old,new))
    for old,new,label in [
        ('get(p, "name") != Some(&V::String(context.operation.clone()))',"false","operation-binding"),
        ('get(m, VERSION_KEY) != Some(&V::String(REVISION.into()))',"false","revision-binding"),
        ('meta_key(k, true)','meta_key(k, false)',"extension-prefix-required"),
    ]:add(label,SCHEMA,old,new)
    context,_=function(main,"validate_context")
    check="    let host_nodes=context.required_capabilities.iter().fold(1u64,|n,p|n.saturating_add(1).saturating_add(p.len()as u64));\n    if host_nodes>bounds.total_nodes(){return Err(Invalid);}\n"
    marker="    for path in &context.required_capabilities {"
    assert context.count(marker)==1
    add("host-context-has-no-tree-node-cap",MAIN,context,context.replace(marker,check+marker))
    policy,_=function(schema,"validate_params")
    for pattern,label in [
        (r'!p\.iter\(\)\.all\(\|\(k, _\)\| \{.*?\}\)',"closed-params"),
        (r'!m\.iter\(\)\.all\(\|\(k, _\)\| \{.*?\}\)',"closed-metadata"),
    ]:
        match=re.search(pattern,policy,re.S)
        assert match,label
        add(label,SCHEMA,match[0],"false")
    begin=policy.index("    if c.len()")
    end=policy.index("    let compact",begin)
    add("closed-carrier",SCHEMA,policy[begin:end],"")
    add("no-second-carrier-decoder",SCHEMA,'crate::v1::scan_compact(s.as_bytes(), bounds)?;','crate::compact::parse_compact(s.as_bytes())?;')
    old,start=function(schema,"literal")
    add("constant-literal-value",SCHEMA,old,old[:start]+"{ string(v) }")
    for name in ["text_content","media_content","tool_use_content","tool_result_content","resource_link","embedded_resource"]:
        old,_=function(schema,name)
        match=re.search(r'get\(m,\s*"type"\)\.is_some_and\(\|v\| literal\(v,\s*(?:"[^"]+"|kind)\)\)',old)
        assert match,name
        add("const-"+name,SCHEMA,old,old[:match.start()]+"true"+old[match.end():])
    for name,slot in [("icon","src"),("implementation","websiteUrl"),("resource_link","uri"),("text_resource_contents","uri"),("blob_resource_contents","uri")]:
        old,start=function(schema,name)
        check='object(v).is_some_and(|m|get(m,"'+slot+'").map_or(true,|v|matches!(v,V::String(s) if s.contains("://"))))'
        add("annotation-"+name+"-"+slot,SCHEMA,old,old[:start]+"{ "+check+" && "+old[start:]+" }")
    for name,slot in [("media_content","data"),("blob_resource_contents","blob")]:
        old,start=function(schema,name)
        check='object(v).is_some_and(|m|get(m,"'+slot+'").map_or(true,|v|matches!(v,V::String(s) if crate::base64url_decode(s.as_bytes()).is_ok())))'
        add("annotation-"+name+"-"+slot,SCHEMA,old,old[:start]+"{ "+check+" && "+old[start:]+" }")
    old,start=function(schema,"reserved_prefix")
    guard='label.eq_ignore_ascii_case("mcp") || label.eq_ignore_ascii_case("modelcontextprotocol")'
    assert old.count(guard)==1
    add("exact-reserved-case",SCHEMA,old,old.replace(guard,'matches!(label,"mcp"|"modelcontextprotocol")'))
    add("keep-top-metadata",MAIN,'.filter(|(name, _)| name != "_meta")','.filter(|_|true)')
    fragment='.filter(|(name, _)| name != "_meta")\n            .cloned()'
    replacement=('.filter(|(name, _)| name != "_meta")\n'
        '.map(|(name,value)|(name.clone(),match (name.as_str(),value){\n'
        '("arguments",JsonValue::Object(fields))=>JsonValue::Object(fields.iter().filter(|(k,_)|k!="_meta").cloned().collect()),\n'
        '_=>value.clone(),\n'
        '}))')
    add("nested-metadata-is-data",MAIN,fragment,replacement)
    for old,new,label in [
        ("operation.is_empty()","false","empty"),
        ("!operation.bytes().all(|byte| (0x20..=0x7e).contains(&byte))","false","ascii"),
        ("operation.len() as u64 > bounds.operation_bytes()","false","bytes"),
    ]:add("operation-"+label,"src/digest.rs",old,new)
