import { readFile, writeFile } from 'node:fs/promises';
import { parse } from 'yaml';

// Ship only the operator-facing input rules, not the full specification or a YAML parser.
const api = parse(await readFile(new URL('../../api/openapi.yaml', import.meta.url), 'utf8'));
const resolve = (schema) => schema.$ref ? api.components.schemas[schema.$ref.split('/').at(-1)] : schema;
const forms = {};
for (const [path, { post }] of Object.entries(api.paths)) {
  const schema = post?.requestBody?.content?.['application/json']?.schema;
  if (!path.startsWith('/api/v1/') || !schema) continue;
  const { properties, required = [] } = resolve(schema);
  const fields = {};
  for (const [name, property] of Object.entries(properties)) {
    const { description, ...rule } = resolve(property);
    if (name === 'quotas') {
      for (const key of rule.propertyNames.enum) {
        fields[key] = { ...rule.additionalProperties, group: name };
      }
    } else if (name === 'backend_config') {
      for (const [key, prop] of Object.entries(rule.properties)) {
        const { description: _desc, ...propRule } = resolve(prop);
        fields[key] = { ...propRule, group: name };
      }
    } else {
      fields[name] = required.includes(name) ? { ...rule, required: true } : rule;
    }
  }
  forms[post.operationId] = fields;
}
const uuid = api.components.parameters.AccountID.schema;
await writeFile(new URL('../src/lib/operationSchemas.ts', import.meta.url),
  `// Generated from api/openapi.yaml by scripts/forms.mjs.\n` +
  `export const schemas = ${JSON.stringify(forms, null, 2)} as const;\n` +
  `export const idRule = ${JSON.stringify({ ...uuid, required: true })} as const;\n`);
