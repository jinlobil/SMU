import { useEffect, useMemo, useState } from "react";
export type DisplayRule = { enabled: boolean; source: string; field: string; matching: string; value: string; screens: string[] };
export function normalizeDisplayPath(value: string): string {
  const text=value.trim().replace(/^"|"$/g, "").replaceAll("/", "\\").toLowerCase();
  const parts:string[]=[];
  for(const part of text.split("\\")){if(!part||part===".")continue;if(part===".."&&parts.length&&parts[parts.length-1]!==".."){parts.pop();continue;}parts.push(part);}
  const prefix=text.startsWith("\\\\")?"\\\\":text.startsWith("\\")?"\\":"";
  return prefix+parts.join("\\");
}
export function displayPaths(record: Record<string, unknown>): string[] {
  const paths:string[]=[];
  const visit=(value:unknown,depth=0)=>{if(depth>5||!value||typeof value!=="object")return;
    if(Array.isArray(value)){value.forEach(item=>visit(item,depth+1));return;}
    Object.entries(value).forEach(([key,item])=>{const name=key.replaceAll("_", "").toLowerCase();
      if(typeof item==="string"&&["path","filepath","filename","file","srcfile","sourcepath","targetpath","source","destination","destinationdetail"].includes(name)){
        if(!["source","destination","destinationdetail"].includes(name)||item.includes("\\")||/^[a-z]:[/\\]/i.test(item))paths.push(item);
      }else if(typeof item==="object")visit(item,depth+1);
    });
  };
  if(record.source==="Outbound Mail"&&record.attachmentId){const raw=(record.raw||record.row||{}) as Record<string,unknown>;visit({path:record.path,attachment:raw.attachment});}
  else visit(record);
  if(Array.isArray(record.paths))record.paths.forEach(path=>{if(typeof path==="string")paths.push(path);});
  return paths.map(normalizeDisplayPath);
}
export function compileDisplayRules(rules:DisplayRule[],screen:string) {
  return rules.filter(rule=>rule.enabled&&rule.field==="file_path"&&rule.screens.includes(screen)).map(rule=>{
    const value=normalizeDisplayPath(rule.value);
    let pattern:RegExp|null=null;
    if(rule.matching==="wildcard"){
      let expression="";
      for(let i=0;i<value.length;i++){
        const char=value[i];
        if(char==="*")expression+=".*";
        else if(char==="?")expression+=".";
        else if(char==="["&&value.indexOf("]",i+1)>i+1){const end=value.indexOf("]",i+1);let content=value.slice(i+1,end);if(content.startsWith("!"))content="^"+content.slice(1);else if(content.startsWith("^"))content="\\^"+content.slice(1);expression+="["+content+"]";i=end;}
        else expression+=char.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
      }
      try{pattern=new RegExp("^"+expression+"(?:\\\\.*)?$");}catch{pattern=null;}
    }
    return {...rule,value,pattern};
  });
}
export function excludedFromView(record:Record<string,unknown>,source:string,rules:ReturnType<typeof compileDisplayRules>):boolean {
  const active=rules.filter(rule=>rule.source===(source==="File"?"DLP":source));
  if(!active.length)return false;
  return displayPaths(record).some(path=>active.some(rule=>rule.matching==="exact"?path===rule.value:rule.matching==="contains"?path.includes(rule.value):rule.matching==="path_prefix"?path===rule.value||path.startsWith(rule.value+"\\"):Boolean(rule.pattern?.test(path))));
}
export function useDisplayExceptions(screen:string){
  const [rules,setRules]=useState<DisplayRule[]>([]);
  useEffect(()=>{let active=true;const controller=new AbortController();
    const load=async()=>{try{const response=await fetch('/api/config/exceptions/events',{signal:controller.signal});if(!response.ok)return;const payload=await response.json();if(active)setRules(payload.data.items||[]);}catch{/* Leave original rows visible if settings are unavailable. */}};
    void load();window.addEventListener('smu-display-exceptions-changed',load);window.addEventListener('focus',load);
    return()=>{active=false;controller.abort();window.removeEventListener('smu-display-exceptions-changed',load);window.removeEventListener('focus',load);};
  },[]);
  const compiled=useMemo(()=>compileDisplayRules(rules,screen),[rules,screen]);
  return (record:Record<string,unknown>,source:string)=>excludedFromView(record,source,compiled);
}
