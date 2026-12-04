import {ReactNode} from "react";
export function SchedulerCheckbox({checked,onChange,children,disabled=false}:{checked:boolean;onChange:(checked:boolean)=>void;children:ReactNode;disabled?:boolean}){return <label className="scheduler-enable"><input type="checkbox" checked={checked} disabled={disabled} onChange={e=>onChange(e.target.checked)}/>{children}</label>;}
