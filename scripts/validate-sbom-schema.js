#!/usr/bin/env node
// Validate an AntiFox SBOM against the vendored official CycloneDX 1.5
// schema (scripts/bom-1.5.schema.json).
//
// Usage: node scripts/validate-sbom-schema.js <schema.json> <sbom.json>
//
// Requires ajv (v8, draft 2020-12) and ajv-formats resolvable via
// NODE_PATH or a parent node_modules. The release workflow installs
// them into a temp prefix:
//
//   AJV_HOME=$(mktemp -d)
//   npm init -y --prefix "$AJV_HOME" >/dev/null
//   npm install --prefix "$AJV_HOME" ajv@8 ajv-formats@3 >/dev/null
//   NODE_PATH="$AJV_HOME/node_modules" node scripts/validate-sbom-schema.js \
//       scripts/bom-1.5.schema.json dist/<pkg>.cdx.json
//
// Exits non-zero (with the validation errors) when the document does
// not conform to the schema.

"use strict";

const fs = require("fs");

let Ajv;
let addFormats;
try {
  // The CycloneDX 1.5 schema targets JSON Schema draft-07, which is
  // Ajv v8's default class (Ajv2020 would be for draft 2020-12 schemas).
  const ajvModule = require("ajv");
  Ajv = ajvModule.default || ajvModule;
  const formatsModule = require("ajv-formats");
  addFormats = formatsModule.default || formatsModule;
} catch (e) {
  console.error(`failed to load ajv/ajv-formats (install them and set NODE_PATH): ${e.message}`);
  process.exit(2);
}

const [schemaPath, sbomPath] = process.argv.slice(2);
if (!schemaPath || !sbomPath) {
  console.error("usage: node scripts/validate-sbom-schema.js <schema.json> <sbom.json>");
  process.exit(2);
}

const ajv = new Ajv({ strict: false, allErrors: true });
try {
  addFormats(ajv, { mode: "full" });
} catch (e) {
  addFormats(ajv);
}

// The CycloneDX 1.5 schema references sibling files (spdx.schema.json,
// jsf-0.82.schema.json, vendored next to it in scripts/). Pre-register
// them by their $id so relative references resolve offline.
const path = require("path");
for (const sibling of ["spdx.schema.json", "jsf-0.82.schema.json"]) {
  const siblingPath = path.join(path.dirname(schemaPath), sibling);
  if (fs.existsSync(siblingPath)) {
    ajv.addSchema(JSON.parse(fs.readFileSync(siblingPath, "utf8")));
  }
}

const schema = JSON.parse(fs.readFileSync(schemaPath, "utf8"));
const sbom = JSON.parse(fs.readFileSync(sbomPath, "utf8"));

let validate;
try {
  validate = ajv.compile(schema);
} catch (e) {
  console.error(`schema failed to compile: ${e.message}`);
  process.exit(2);
}

if (validate(sbom)) {
  console.log(`${sbomPath} is valid against ${schemaPath}`);
  process.exit(0);
}

console.error(`${sbomPath} FAILED schema validation:`);
for (const err of validate.errors || []) {
  const where = err.instancePath || "<root>";
  console.error(`  ${where}: ${err.message}`);
}
process.exit(1);
