import test from "node:test";
import assert from "node:assert/strict";
import {searchPeople,validateTree,cleanPerson,ancestors} from "../src/model.js";
const people=[{id:"a",name:"Root Ancestor",parent:null},{id:"b",name:"Same Name",parent:"a"},{id:"c",name:"Other Branch",parent:"a"},{id:"d",name:"Same Name",parent:"c"},{id:"e",name:"Deep Person",aliases:"Dép",parent:"d"}];
test("search all nested members, aliases and ancestor disambiguation",()=>{assert.equal(searchPeople(people,"deep person")[0].id,"e");assert.equal(searchPeople(people,"other branch same name")[0].id,"d");assert.equal(searchPeople(people,"dep")[0].id,"e");assert.equal(searchPeople(people,"same name").length,2);assert.deepEqual(ancestors("e",people).map(p=>p.id),["a","c","d","e"]);assert.deepEqual(searchPeople(people,"not found"),[])});
test("reject cycles, duplicates and missing links",()=>{assert.equal(validateTree(people),true);assert.throws(()=>validateTree([...people,{id:"x",name:"Cycle",parent:"x"}]));assert.throws(()=>validateTree([...people,{id:"x",name:"Missing",parent:"z"}]));assert.throws(()=>validateTree([...people,people[0]]));assert.throws(()=>cleanPerson({name:""},"x"))});

test("optional contact details remain blank by default",()=>{const blank=cleanPerson({name:"Test"},"person");assert.equal(blank.phone,"");assert.equal(blank.address,"");const filled=cleanPerson({name:"Test",phone:"+61 400 000 000",address:"Test address"},"person");assert.equal(filled.phone,"+61 400 000 000");assert.equal(filled.address,"Test address")});
