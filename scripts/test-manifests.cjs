/**
 * Manifest and configuration consistency checks.
 *
 * Two threat models covered here:
 *
 * 1. DRIFT: the nginx configuration exists in three places (deploy/nginx.conf
 *    baked into the image, the inline ConfigMap in deploy/deployment.yaml
 *    which overrides it at runtime, and the docs). A scripted edit once
 *    broke the inline copy (commit b9d3534) and the copies had silently
 *    drifted. The test asserts byte-identity plus the security properties
 *    (TLS 1.3-only, ML-KEM curve list, sidecar proxy).
 *
 * 2. SILENT WIDENING: this is a security-posture repo; a careless future
 *    edit that widened the prober's ClusterRole, dropped the pod
 *    securityContext, or pointed images at an unpinned tag should fail
 *    here — not ship.
 *
 * Run via: npm run test:manifests
 */

const fs = require('fs');
const path = require('path');
const yaml = require('js-yaml');

const ROOT = path.join(__dirname, '..');

let failures = 0;
let passed = 0;

function check(label, ok, detail) {
  if (!ok) failures++;
  else passed++;
  console.log(
    `  ${ok ? 'PASS' : 'FAIL'}  ${label}` + (ok || !detail ? '' : `\n         ${detail}`),
  );
}

function docs(rel) {
  return yaml.loadAll(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

// ===========================================================================
// Part 1 — nginx configuration copies
// ===========================================================================

function extractInlineNginxConf(yamlText) {
  const lines = yamlText.split('\n');
  const idx = lines.findIndex((l) => l.trim() === 'nginx.conf: |');
  if (idx === -1) return null;

  let baseIndent = null;
  const out = [];
  for (const line of lines.slice(idx + 1)) {
    if (line.trim() === '') {
      out.push('');
      continue;
    }
    if (baseIndent === null) {
      baseIndent = line.match(/^ */)[0].length;
    }
    if (!line.startsWith(' '.repeat(baseIndent))) break;
    out.push(line.slice(baseIndent));
  }
  while (out.length && out[out.length - 1] === '') out.pop();
  return out.join('\n');
}

console.log('=== nginx configuration copies ===');

const fileConf = fs.readFileSync(path.join(ROOT, 'deploy/nginx.conf'), 'utf8').replace(/\s+$/, '');
const deploymentYaml = fs.readFileSync(path.join(ROOT, 'deploy/deployment.yaml'), 'utf8');
const inlineConf = extractInlineNginxConf(deploymentYaml);

check('inline ConfigMap found in deployment.yaml', inlineConf !== null);
if (inlineConf !== null) {
  check(
    'inline ConfigMap identical to deploy/nginx.conf',
    inlineConf === fileConf,
    'drift between the baked copy and the runtime copy!',
  );
}
check(
  'nginx listens on TLS 1.3 only (self-audit regression)',
  /ssl_protocols TLSv1\.3;/.test(fileConf) && !/TLSv1\.2/.test(fileConf),
);
check(
  'nginx offers the ML-KEM hybrid group explicitly',
  /ssl_ecdh_curve X25519MLKEM768:/.test(fileConf),
);
check(
  'nginx proxies /probe/ to the sidecar on localhost only',
  /location \/probe\/ \{[\s\S]*proxy_pass http:\/\/127\.0\.0\.1:8080\//.test(fileConf),
);

// ===========================================================================
// Part 2 — security posture of the manifests
// ===========================================================================

console.log('=== prober RBAC (must be exactly this narrow) ===');

const rbacDocs = docs('deploy/rbac.yaml');
const role = rbacDocs.find((d) => d && d.kind === 'ClusterRole');
const binding = rbacDocs.find((d) => d && d.kind === 'ClusterRoleBinding');
const sa = rbacDocs.find((d) => d && d.kind === 'ServiceAccount');

const expectedRules = [
  { apiGroups: [''], resources: ['services'], verbs: ['get', 'list'] },
  { apiGroups: ['route.openshift.io'], resources: ['routes'], verbs: ['get', 'list'] },
];

check(
  'ClusterRole rules are exactly services+routes get/list',
  JSON.stringify(role?.rules) === JSON.stringify(expectedRules),
  `actual rules: ${JSON.stringify(role?.rules)}`,
);
check(
  'ClusterRole grants no secrets/pods/write access (invariant)',
  JSON.stringify(role?.rules).indexOf('secrets') === -1 &&
    JSON.stringify(role?.rules).indexOf('pods') === -1 &&
    JSON.stringify(role?.rules).indexOf('create') === -1 &&
    JSON.stringify(role?.rules).indexOf('update') === -1 &&
    JSON.stringify(role?.rules).indexOf('delete') === -1,
);
check('binding roleRef points at the prober role', binding?.roleRef?.name === 'crypto-dashboard-tls-prober');
check(
  'binding subject is the prober ServiceAccount in crypto-dashboard',
  binding?.subjects?.[0]?.kind === 'ServiceAccount' &&
    binding?.subjects?.[0]?.name === 'crypto-dashboard-prober' &&
    binding?.subjects?.[0]?.namespace === 'crypto-dashboard',
);
check('ServiceAccount name', sa?.metadata?.name === 'crypto-dashboard-prober');

console.log('=== optional RHOSO reader (read-only custom resources, never Secrets) ===');

const rhosoDocs = docs('deploy/rhoso-rbac.yaml');
const rhosoRole = rhosoDocs.find((d) => d && d.kind === 'ClusterRole');
const rhosoBinding = rhosoDocs.find((d) => d && d.kind === 'ClusterRoleBinding');

check(
  'manifest holds exactly a ClusterRole and its binding',
  JSON.stringify(rhosoDocs.filter(Boolean).map((d) => d.kind)) ===
    JSON.stringify(['ClusterRole', 'ClusterRoleBinding']),
);
check(
  'rules are exactly control planes, node sets and cert-manager certificates, get/list',
  JSON.stringify(rhosoRole?.rules) ===
    JSON.stringify([
      { apiGroups: ['core.openstack.org'], resources: ['openstackcontrolplanes'], verbs: ['get', 'list'] },
      { apiGroups: ['dataplane.openstack.org'], resources: ['openstackdataplanenodesets'], verbs: ['get', 'list'] },
      { apiGroups: ['cert-manager.io'], resources: ['certificates'], verbs: ['get', 'list'] },
    ]),
  `actual rules: ${JSON.stringify(rhosoRole?.rules)}`,
);
check(
  'no core-group resources, no secrets/pods, no wildcards, no write verbs (invariant)',
  (rhosoRole?.rules ?? []).every(
    (r) =>
      !r.apiGroups.includes('') &&
      !r.apiGroups.includes('*') &&
      !r.resources.includes('*') &&
      r.verbs.every((v) => v === 'get' || v === 'list'),
  ) &&
    JSON.stringify(rhosoRole?.rules).indexOf('secrets') === -1 &&
    JSON.stringify(rhosoRole?.rules).indexOf('pods') === -1,
);
check(
  'binding points at the reader role and only at the prober ServiceAccount',
  rhosoBinding?.roleRef?.name === rhosoRole?.metadata?.name &&
    rhosoBinding?.subjects?.length === 1 &&
    rhosoBinding.subjects[0].kind === 'ServiceAccount' &&
    rhosoBinding.subjects[0].name === 'crypto-dashboard-prober' &&
    rhosoBinding.subjects[0].namespace === 'crypto-dashboard',
);
check(
  'the default prober role is untouched by the RHOSO tab',
  JSON.stringify(role?.rules).indexOf('openstack') === -1 &&
    JSON.stringify(role?.rules).indexOf('cert-manager') === -1,
);

console.log('=== deployment pod security posture ===');

const deployDocs = docs('deploy/deployment.yaml');
const deployment = deployDocs.find((d) => d && d.kind === 'Deployment');
const podSpec = deployment?.spec?.template?.spec;

check(
  'pod runs as non-root with RuntimeDefault seccomp',
  podSpec?.securityContext?.runAsNonRoot === true &&
    podSpec?.securityContext?.seccompProfile?.type === 'RuntimeDefault',
);
for (const c of podSpec?.containers ?? []) {
  check(
    `container "${c.name}": no privilege escalation, all caps dropped`,
    c.securityContext?.allowPrivilegeEscalation === false &&
      c.securityContext?.capabilities?.drop?.[0] === 'ALL',
  );
}
check(
  'pod uses the prober ServiceAccount',
  podSpec?.serviceAccountName === 'crypto-dashboard-prober',
);
check(
  'exactly the two expected containers',
  JSON.stringify(podSpec?.containers.map((c) => c.name)) ===
    JSON.stringify(['crypto-dashboard', 'tls-prober']),
);
for (const c of podSpec?.containers ?? []) {
  check(
    `container "${c.name}": image is a pinned quay.io reference`,
    /^quay\.io\/xsgordon\/[\w-]+:v\d+\.\d+\.\d+$/.test(c.image),
    `image: ${c.image}`,
  );
}

console.log('=== node FIPS agent (must stay unprivileged and unreachable by default) ===');

const agentDocs = docs('deploy/node-agent.yaml');
const agentSet = agentDocs.find((d) => d && d.kind === 'DaemonSet');
const agentSa = agentDocs.find((d) => d && d.kind === 'ServiceAccount');
const agentSvc = agentDocs.find((d) => d && d.kind === 'Service');
const agentPolicy = agentDocs.find((d) => d && d.kind === 'NetworkPolicy');
const agentPod = agentSet?.spec?.template?.spec;
const agentContainer = agentPod?.containers?.[0];
const agentLabels = agentSet?.spec?.template?.metadata?.labels;

check(
  'manifest holds exactly SA, DaemonSet, Service, NetworkPolicy (no RBAC, no SCC)',
  JSON.stringify(agentDocs.filter(Boolean).map((d) => d.kind)) ===
    JSON.stringify(['ServiceAccount', 'DaemonSet', 'Service', 'NetworkPolicy']),
);
check(
  'agent has no API token (SA and pod both opt out)',
  agentSa?.automountServiceAccountToken === false &&
    agentPod?.automountServiceAccountToken === false &&
    agentPod?.serviceAccountName === agentSa?.metadata?.name,
);
check(
  'agent uses no host namespaces',
  !agentPod?.hostNetwork && !agentPod?.hostPID && !agentPod?.hostIPC,
);
check(
  'agent mounts nothing from the host (only its serving-cert secret)',
  agentPod?.volumes?.length === 1 &&
    typeof agentPod.volumes[0].secret?.secretName === 'string' &&
    !JSON.stringify(agentPod.volumes).includes('hostPath'),
);
check(
  'agent pod runs as non-root with RuntimeDefault seccomp',
  agentPod?.securityContext?.runAsNonRoot === true &&
    agentPod?.securityContext?.seccompProfile?.type === 'RuntimeDefault',
);
check(
  'agent container: single, unprivileged, read-only root, all caps dropped',
  agentPod?.containers?.length === 1 &&
    agentContainer?.securityContext?.allowPrivilegeEscalation === false &&
    agentContainer?.securityContext?.readOnlyRootFilesystem === true &&
    agentContainer?.securityContext?.capabilities?.drop?.[0] === 'ALL' &&
    agentContainer?.securityContext?.privileged !== true,
);
check(
  'agent image is the same reference as the tls-prober sidecar (release bumps both)',
  agentContainer?.image ===
    podSpec?.containers?.find((c) => c.name === 'tls-prober')?.image,
  `agent: ${agentContainer?.image}`,
);
check(
  'agent runs the prober in --node-agent mode',
  JSON.stringify(agentContainer?.command) ===
    JSON.stringify(['python3', '/opt/prober/prober.py', '--node-agent']),
);
check(
  'agent schedules on every node (tolerates all taints)',
  JSON.stringify(agentPod?.tolerations) === JSON.stringify([{ operator: 'Exists' }]),
);
check(
  'Service is headless, selects the agents, and requests a service-CA cert',
  agentSvc?.spec?.clusterIP === 'None' &&
    JSON.stringify(agentSvc?.spec?.selector) === JSON.stringify(agentLabels) &&
    agentSvc?.metadata?.annotations?.['service.beta.openshift.io/serving-cert-secret-name'] ===
      agentPod?.volumes?.[0]?.secret?.secretName,
);
check(
  'NetworkPolicy admits only the dashboard pod, only on the agent port',
  JSON.stringify(agentPolicy?.spec?.podSelector?.matchLabels) === JSON.stringify(agentLabels) &&
    JSON.stringify(agentPolicy?.spec?.policyTypes) === JSON.stringify(['Ingress']) &&
    JSON.stringify(agentPolicy?.spec?.ingress) ===
      JSON.stringify([
        {
          from: [{ podSelector: { matchLabels: { app: 'crypto-dashboard' } } }],
          ports: [{ protocol: 'TCP', port: 8444 }],
        },
      ]),
);
check(
  'dashboard pod template carries the label the NetworkPolicy admits',
  deployment?.spec?.template?.metadata?.labels?.app === 'crypto-dashboard',
);

console.log('');
if (failures) {
  console.error(`${failures} manifest/config check(s) FAILED`);
  process.exit(1);
}
console.log(`All manifest and configuration checks passed (${passed} checks).`);
