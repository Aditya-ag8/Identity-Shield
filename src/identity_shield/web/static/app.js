/* Identity Shield Control Plane — Frontend Application */

const STATE = {
  view: "overview",
  app: null,
  overviewCloud: "all",
  selectedRuleset: "baseline-v1",
  selectedRunId: "",
  attacksData: null,
  attackCloud: "all",
  addAttackCloud: "aws",
  showAddAttack: false,
  variantsData: null,
  varFilterCloud: "all",
  varFilterTech: "",
  varFilterSet: "",
  campCloud: "all",
  campMode: "synthetic",
  campExpanded: false,
  varRunBusy: false,
  rulesData: null,
  rulesTab: "rules",
  showAddRule: false,
  ruleFilterCloud: "all",
  ruleFilterSet: "",
  ruleFilterLevel: "",
  auditRuleset: "baseline-v1",
  auditData: null,
  dynamicRulesData: null,
  dynamicAlertsData: null,
  showAddDynRule: false,
  proxyData: null,
  proxyProfiles: null,
  proxyTab: "traffic",
  proxySearch: "",
  proxyKind: "",
  proxyCloud: "all",
  proxyAlertsOnly: false,
  proxySimScenario: "mixed",
  proxyEventSource: null,
  logsData: null,
  logsTab: "events",
  logsRunId: "",
  logsCloud: "all",
  logsSearch: "",
  logsAlertsOnly: false,
  labCloud: "aws",
  probeData: null,
  probeTab: "buckets",
  doctorData: null,
  templatesData: null,
  templateTab: "single-account",
  connCloud: "aws",
  connMode: "profile",
  gcpConnMode: "gcloud_adc",
  azureConnMode: "az_cli",
  mcCensusData: null,
  activeJobId: null,
  jobLines: [],
  jobStatus: "idle",
  jobProgress: { completed: 0, total: 0, succeeded: 0, detected: 0, evaded: 0, failed: 0, detection_rate: 0 },
  jobSeries: [],
  lastRunId: "",
  closedLoopMode: "both",
  closedLoopCloud: "all",
  closedLoopPreview: null,
  closedLoopReport: null,
  toolsStatus: null,
  cliHistory: [],
  cliOutputs: [],
};

const VIEW_TITLES = {
  overview: "Overview",
  connections: "Connections",
  lab: "Lab Resources",
  attacks: "Attacks",
  variants: "Variants",
  campaigns: "Campaigns",
  proxy: "Live Security Proxy",
  rules: "Rules & Thresholds",
  logs: "Logs",
  cli: "CLI Console",
};

const AWS_REGIONS = [
  { value: "eu-west-1", hint: "Ireland" },
  { value: "us-east-1", hint: "N. Virginia" },
  { value: "us-east-2", hint: "Ohio" },
  { value: "us-west-2", hint: "Oregon" },
  { value: "eu-central-1", hint: "Frankfurt" },
  { value: "eu-west-2", hint: "London" },
  { value: "ap-south-1", hint: "Mumbai" },
  { value: "ap-southeast-1", hint: "Singapore" },
  { value: "ap-northeast-1", hint: "Tokyo" },
  { value: "ca-central-1", hint: "Canada" },
];

const GCP_REGIONS = [
  { value: "us-central1", hint: "Iowa" },
  { value: "us-east1", hint: "South Carolina" },
  { value: "europe-west1", hint: "Belgium" },
  { value: "europe-west2", hint: "London" },
  { value: "asia-south1", hint: "Mumbai" },
  { value: "asia-southeast1", hint: "Singapore" },
];

const AZURE_LOCATIONS = [
  { value: "eastus", hint: "East US" },
  { value: "westus2", hint: "West US 2" },
  { value: "westeurope", hint: "West Europe" },
  { value: "uksouth", hint: "UK South" },
  { value: "centralindia", hint: "Central India" },
  { value: "southeastasia", hint: "Southeast Asia" },
];

const SERVICE_OPERATIONS = {
  ec2: [
    { value: "describe_vpcs", hint: "DescribeVpcs" },
    { value: "describe_instances", hint: "DescribeInstances" },
    { value: "describe_security_groups", hint: "DescribeSecurityGroups" },
    { value: "describe_subnets", hint: "DescribeSubnets" },
    { value: "describe_regions", hint: "DescribeRegions" },
  ],
  s3: [
    { value: "list_buckets", hint: "ListBuckets" },
    { value: "head_bucket", hint: "HeadBucket" },
    { value: "list_objects_v2", hint: "ListBucket" },
    { value: "get_object", hint: "GetObject" },
  ],
  iam: [
    { value: "list_users", hint: "ListUsers" },
    { value: "list_roles", hint: "ListRoles" },
    { value: "list_policies", hint: "ListPolicies" },
    { value: "list_access_keys", hint: "ListAccessKeys" },
    { value: "get_account_authorization_details", hint: "GetAccountAuthorizationDetails" },
  ],
  sts: [
    { value: "get_caller_identity", hint: "GetCallerIdentity" },
    { value: "get_access_key_info", hint: "GetAccessKeyInfo" },
  ],
  secretsmanager: [
    { value: "list_secrets", hint: "ListSecrets" },
  ],
  kms: [
    { value: "list_keys", hint: "ListKeys" },
    { value: "list_aliases", hint: "ListAliases" },
  ],
  lambda: [
    { value: "list_functions", hint: "ListFunctions" },
  ],
  rds: [
    { value: "describe_db_instances", hint: "DescribeDBInstances" },
  ],
  cloudtrail: [
    { value: "describe_trails", hint: "DescribeTrails" },
  ],
  ssm: [
    { value: "describe_instance_information", hint: "DescribeInstanceInformation" },
  ],
  "iam.googleapis.com": [
    { value: "CreateServiceAccountKey", hint: "google.iam.admin.v1.CreateServiceAccountKey" },
    { value: "ListServiceAccounts", hint: "google.iam.admin.v1.ListServiceAccounts" },
  ],
  "secretmanager.googleapis.com": [
    { value: "AccessSecretVersion", hint: "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion" },
    { value: "ListSecrets", hint: "google.cloud.secretmanager.v1.SecretManagerService.ListSecrets" },
  ],
  "storage.googleapis.com": [
    { value: "storage.objects.get", hint: "storage.objects.get" },
    { value: "storage.objects.list", hint: "storage.objects.list" },
  ],
  "compute.googleapis.com": [
    { value: "v1.compute.instances.list", hint: "v1.compute.instances.list" },
    { value: "v1.compute.firewalls.list", hint: "v1.compute.firewalls.list" },
  ],
  "cloudresourcemanager.googleapis.com": [
    { value: "SetIamPolicy", hint: "google.cloud.resourcemanager.v3.Projects.SetIamPolicy" },
  ],
  "Microsoft.Authorization": [
    { value: "roleAssignments/write", hint: "Microsoft.Authorization/roleAssignments/write" },
    { value: "roleAssignments/read", hint: "Microsoft.Authorization/roleAssignments/read" },
  ],
  "Microsoft.KeyVault": [
    { value: "SecretGet", hint: "SecretGet" },
    { value: "SecretList", hint: "SecretList" },
  ],
  "Microsoft.EntraID": [
    { value: "Add service principal credentials", hint: "Add service principal credentials" },
    { value: "UserSignIn", hint: "UserSignIn" },
  ],
  "Microsoft.Compute": [
    { value: "virtualMachines/read", hint: "Microsoft.Compute/virtualMachines/read" },
  ],
};

const ATTACK_PRESETS = {
  vpc_enum: {
    cloud_provider: "aws",
    technique_id: "T1538",
    name: "VPC & Network Discovery",
    tactic: "discovery",
    service: "ec2",
    operation: "describe_vpcs",
    event_names: "DescribeVpcs",
    kwargs: "{}",
    requires_data_events: false,
  },
  s3_probe: {
    cloud_provider: "aws",
    technique_id: "T1530.custom",
    name: "Target Bucket Existence Check",
    tactic: "collection",
    service: "s3",
    operation: "head_bucket",
    event_names: "HeadBucket",
    kwargs: '{"Bucket": "{bucket}"}',
    requires_data_events: false,
  },
  secrets_enum: {
    cloud_provider: "aws",
    technique_id: "T1555.custom",
    name: "Secrets Manager Enumeration",
    tactic: "credential-access",
    service: "secretsmanager",
    operation: "list_secrets",
    event_names: "ListSecrets",
    kwargs: "{}",
    requires_data_events: false,
  },
  iam_policies: {
    cloud_provider: "aws",
    technique_id: "T1087.custom",
    name: "IAM Policy Enumeration",
    tactic: "discovery",
    service: "iam",
    operation: "list_policies",
    event_names: "ListPolicies",
    kwargs: "{}",
    requires_data_events: false,
  },
  lambda_list: {
    cloud_provider: "aws",
    technique_id: "T1526.custom",
    name: "Lambda Function Discovery",
    tactic: "discovery",
    service: "lambda",
    operation: "list_functions",
    event_names: "ListFunctions",
    kwargs: "{}",
    requires_data_events: false,
  },
  gcp_sa_key: {
    cloud_provider: "gcp",
    technique_id: "T1098.GCP09",
    name: "Custom GCP Service Account Key Creation",
    tactic: "persistence",
    service: "iam.googleapis.com",
    operation: "CreateServiceAccountKey",
    event_names: "google.iam.admin.v1.CreateServiceAccountKey",
    kwargs: "{}",
    requires_data_events: false,
  },
  gcp_secret: {
    cloud_provider: "gcp",
    technique_id: "T1555.GCP09",
    name: "Custom GCP Secret Version Exfiltration",
    tactic: "credential-access",
    service: "secretmanager.googleapis.com",
    operation: "AccessSecretVersion",
    event_names: "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
    kwargs: "{}",
    requires_data_events: false,
  },
  gcp_gcs: {
    cloud_provider: "gcp",
    technique_id: "T1530.GCP09",
    name: "Custom GCS Data Bucket Read",
    tactic: "collection",
    service: "storage.googleapis.com",
    operation: "storage.objects.get",
    event_names: "storage.objects.get",
    kwargs: "{}",
    requires_data_events: false,
  },
  azure_rbac: {
    cloud_provider: "azure",
    technique_id: "T1098.AZ09",
    name: "Custom Azure RBAC Owner Assignment",
    tactic: "privilege-escalation",
    service: "Microsoft.Authorization",
    operation: "roleAssignments/write",
    event_names: "Microsoft.Authorization/roleAssignments/write",
    kwargs: "{}",
    requires_data_events: false,
  },
  azure_kv: {
    cloud_provider: "azure",
    technique_id: "T1555.AZ09",
    name: "Custom Azure Key Vault Secret Extraction",
    tactic: "credential-access",
    service: "Microsoft.KeyVault",
    operation: "SecretGet",
    event_names: "SecretGet,SecretList",
    kwargs: "{}",
    requires_data_events: false,
  },
  azure_vm: {
    cloud_provider: "azure",
    technique_id: "T1580.AZ09",
    name: "Custom Azure Compute VM Discovery",
    tactic: "discovery",
    service: "Microsoft.Compute",
    operation: "virtualMachines/read",
    event_names: "Microsoft.Compute/virtualMachines/read",
    kwargs: "{}",
    requires_data_events: false,
  },
};

const SIGMA_TEMPLATES = {
  vpc: {
    filename: "custom-vpc-enum.yml",
    yaml: `title: Custom AWS VPC Enumeration
id: custom-vpc-001
status: test
description: Detects EC2 DescribeVpcs discovery calls
tags:
  - attack.discovery
  - attack.t1538
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: ec2.amazonaws.com
    eventName: DescribeVpcs
  condition: selection
level: medium`,
  },
  secrets: {
    filename: "custom-secrets-enum.yml",
    yaml: `title: Custom Secrets Manager Enumeration
id: custom-secrets-001
status: test
description: Detects Secrets Manager ListSecrets API calls
tags:
  - attack.credential_access
  - attack.t1555
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: secretsmanager.amazonaws.com
    eventName: ListSecrets
  condition: selection
level: high`,
  },
  s3_probe: {
    filename: "custom-s3-probe.yml",
    yaml: `title: Custom S3 Bucket Probe
id: custom-s3-001
status: test
description: Detects HeadBucket or ListBucket enumeration
tags:
  - attack.collection
  - attack.t1530
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: s3.amazonaws.com
    eventName:
      - HeadBucket
      - ListBucket
  condition: selection
level: medium`,
  },
  gcp_sa_key: {
    filename: "custom-gcp-sa-key.yml",
    yaml: `title: Custom GCP Service Account Key Creation
id: custom-gcp-sakey-001
status: test
description: Detects GCP IAM CreateServiceAccountKey calls across Cloud Audit Logs
tags:
  - attack.persistence
  - attack.t1098.001
logsource:
  product: gcp
  service: gcp.audit
detection:
  selection:
    protoPayload.serviceName: iam.googleapis.com
    protoPayload.methodName|contains: CreateServiceAccountKey
  condition: selection
level: high`,
  },
  gcp_secret: {
    filename: "custom-gcp-secret.yml",
    yaml: `title: Custom GCP Secret Manager Access
id: custom-gcp-secret-001
status: test
description: Detects GCP Secret Manager AccessSecretVersion lookups
tags:
  - attack.credential_access
  - attack.t1555.006
logsource:
  product: gcp
  service: gcp.audit
detection:
  selection:
    protoPayload.serviceName: secretmanager.googleapis.com
    protoPayload.methodName|contains: AccessSecretVersion
  condition: selection
level: high`,
  },
  azure_kv: {
    filename: "custom-azure-keyvault.yml",
    yaml: `title: Custom Azure Key Vault Secret Retrieval
id: custom-az-kv-001
status: test
description: Detects Azure Key Vault SecretGet / SecretList telemetry
tags:
  - attack.credential_access
  - attack.t1555.006
logsource:
  product: azure
  service: activitylogs
detection:
  selection_op:
    operationName.value:
      - SecretGet
      - SecretList
  selection_norm:
    eventName:
      - SecretGet
      - SecretList
  condition: selection_op or selection_norm
level: high`,
  },
  azure_rbac: {
    filename: "custom-azure-rbac.yml",
    yaml: `title: Custom Azure RBAC Role Assignment Write
id: custom-az-rbac-001
status: test
description: Detects Azure Authorization roleAssignments/write escalation
tags:
  - attack.privilege_escalation
  - attack.t1098.003
logsource:
  product: azure
  service: activitylogs
detection:
  selection:
    operationName.value|contains: roleAssignments/write
  condition: selection
level: high`,
  },
  blank: {
    filename: "custom-rule.yml",
    yaml: `title: Custom Detection Rule
id: custom-001
status: test
tags:
  - attack.discovery
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: sts.amazonaws.com
    eventName: GetCallerIdentity
  condition: selection
level: low`,
  },
};

const COMBO_OPTIONS = {};

function esc(val) {
  if (val === null || val === undefined) return "";
  return String(val)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function pct(val) {
  if (val === null || val === undefined || Number.isNaN(Number(val))) return "n/a";
  return `${(Number(val) * 100).toFixed(1)}%`;
}

/* ------------------------------------------------------------------ */
/* Zero-Dependency Crisp SVG Outcome & Real-Time Streaming Charts     */
/* ------------------------------------------------------------------ */

function renderBarChartSvg(items, { targetRatio = null, valueLabel = "Rate", emptyText = "No chart data yet." } = {}) {
  if (!items || !items.length) {
    return `<div class="muted-text small-text" style="padding:26px 8px;text-align:center">${esc(emptyText)}</div>`;
  }
  const rows = items.slice(0, 14);
  const labelW = 165;
  const barW = 360;
  const rightW = 92;
  const rowH = 26;
  const topPad = 14;
  const totalW = labelW + barW + rightW;
  const totalH = topPad + rows.length * rowH + 18;
  const targetX = targetRatio !== null ? labelW + Math.round(Math.max(0, Math.min(1, targetRatio)) * barW) : null;

  const gridLines = [0, 0.25, 0.5, 0.75, 1.0].map((tick) => {
    const x = labelW + Math.round(tick * barW);
    return `
      <line x1="${x}" y1="${topPad - 4}" x2="${x}" y2="${totalH - 18}" stroke="#e5e9f0" stroke-width="1"/>
      <text x="${x}" y="${totalH - 4}" text-anchor="middle" font-size="10" fill="#818b98">${Math.round(tick * 100)}%</text>
    `;
  }).join("");

  const bars = rows.map((it, idx) => {
    const y = topPad + idx * rowH;
    const ratio = Math.max(0, Math.min(1, Number(it.ratio || 0)));
    const w = Math.max(ratio > 0 ? 3 : 0, Math.round(ratio * barW));
    const fill = it.color || "var(--ok)";
    return `
      <g class="svg-bar">
        <title>${esc(it.tooltip || `${it.label}: ${(ratio * 100).toFixed(1)}%`)}</title>
        <text x="4" y="${y + 14}" font-size="11.5" fill="#1f2328">${esc(String(it.label).slice(0, 24))}</text>
        <rect x="${labelW}" y="${y + 2}" width="${barW}" height="15" rx="3" fill="#f1f3f5"/>
        <rect x="${labelW}" y="${y + 2}" width="${w}" height="15" rx="3" fill="${fill}"/>
        <text x="${labelW + barW + 8}" y="${y + 13.5}" font-size="11" fill="#1f2328">${esc(it.meta || `${(ratio * 100).toFixed(1)}%`)}</text>
      </g>
    `;
  }).join("");

  const targetLineHtml = targetX !== null
    ? `<line x1="${targetX}" y1="${topPad - 4}" x2="${targetX}" y2="${totalH - 18}" stroke="#9a6700" stroke-width="1.5" stroke-dasharray="4 3"/>`
    : "";

  return `
    <svg class="chart-svg" viewBox="0 0 ${totalW} ${totalH}" role="img" aria-label="${esc(valueLabel)} Chart">
      ${gridLines}
      ${bars}
      ${targetLineHtml}
    </svg>
  `;
}

function renderLiveCampaignSvg(progress, series) {
  const pts = (series || []).slice(-80);
  if (!pts.length) {
    return `<div class="muted-text small-text" style="padding:26px 8px;text-align:center">Live trial execution bars &amp; cumulative detection rate trend appear here in real time while a campaign runs.</div>`;
  }
  const w = 780;
  const h = 158;
  const left = 44;
  const rightPad = 14;
  const plotW = w - left - rightPad;
  const plotH = 112;
  const baseY = 128;

  const grid = [0, 25, 50, 75, 100].map((v) => {
    const y = baseY - (v / 100) * plotH;
    return `<line x1="${left}" y1="${y}" x2="${left + plotW}" y2="${y}" stroke="#e5e9f0" stroke-width="1"/><text x="${left - 6}" y="${y + 3.5}" text-anchor="end" font-size="10" fill="#818b98">${v}%</text>`;
  }).join("");

  const slotW = plotW / Math.max(pts.length, 1);
  const bw = Math.max(3, Math.min(18, slotW * 0.72));
  const bars = pts.map((pt, idx) => {
    const x = left + idx * slotW + (slotW - bw) / 2;
    const color = pt.status === "detected" ? "var(--ok)" : pt.status === "evaded" ? "#cf222e" : pt.status === "benign" ? "#59636e" : "#d0d7de";
    const bh = pt.status === "detected" || pt.status === "evaded" ? 40 : 18;
    return `<rect class="svg-bar" x="${x.toFixed(1)}" y="${baseY - bh}" width="${bw.toFixed(1)}" height="${bh}" rx="2" fill="${color}" opacity="0.28"><title>#${pt.index} ${esc(pt.variant_id)} (${esc(pt.status.toUpperCase())}) — Live Det Rate: ${pt.detection_rate}%</title></rect>`;
  }).join("");

  const polyPts = pts.map((pt, idx) => {
    const x = left + idx * slotW + slotW / 2;
    const y = baseY - (Math.max(0, Math.min(100, Number(pt.detection_rate || 0))) / 100) * plotH;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(" ");

  const dots = pts.map((pt, idx) => {
    const x = left + idx * slotW + slotW / 2;
    const y = baseY - (Math.max(0, Math.min(100, Number(pt.detection_rate || 0))) / 100) * plotH;
    const color = pt.status === "detected" ? "var(--ok)" : pt.status === "evaded" ? "#cf222e" : "#818b98";
    return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3" fill="${color}"><title>#${pt.index} ${esc(pt.variant_id)}: ${pt.status.toUpperCase()} · Cumulative ${pt.detection_rate}%</title></circle>`;
  }).join("");

  return `
    <svg class="chart-svg" viewBox="0 0 ${w} ${h}">
      ${grid}
      ${bars}
      <polyline fill="none" stroke="#1f2328" stroke-width="2" points="${polyPts}"/>
      ${dots}
      <text x="${left}" y="${h - 6}" font-size="10.5" fill="#59636e">Trial #${pts[0].index}</text>
      <text x="${left + plotW}" y="${h - 6}" text-anchor="end" font-size="10.5" fill="#59636e">Trial #${pts[pts.length - 1].index} (${esc((progress || {}).detection_rate ?? pts[pts.length - 1].detection_rate)}% detected)</text>
    </svg>
  `;
}

function renderLiveProxyTimelineSvg(events, threshold = 70) {
  const pts = (events || []).slice(0, 50).reverse();
  if (!pts.length) {
    return `<div class="muted-text small-text" style="padding:26px 8px;text-align:center">Start Proxy or send a probe to watch Risk Scores stream live in real time.</div>`;
  }
  const w = 640;
  const h = 158;
  const left = 40;
  const plotW = w - left - 14;
  const plotH = 112;
  const baseY = 128;

  const grid = [0, 50, 100].map((v) => {
    const y = baseY - (v / 100) * plotH;
    return `<line x1="${left}" y1="${y}" x2="${left + plotW}" y2="${y}" stroke="#e5e9f0" stroke-width="1"/><text x="${left - 6}" y="${y + 3.5}" text-anchor="end" font-size="10" fill="#818b98">${v}</text>`;
  }).join("");

  const thrY = baseY - (Math.max(0, Math.min(100, Number(threshold || 70))) / 100) * plotH;
  const slotW = plotW / Math.max(pts.length, 1);
  const bw = Math.max(4, Math.min(16, slotW * 0.7));
  const bars = pts.map((ev, idx) => {
    const score = Math.max(4, Math.min(100, Number(ev.risk_score || 0)));
    const bh = (score / 100) * plotH;
    const x = left + idx * slotW + (slotW - bw) / 2;
    const act = ev.action_taken || "allowed";
    const fill = act === "blocked" ? "#cf222e" : act === "alerted" ? "#9a6700" : "var(--ok)";
    return `<rect class="svg-bar" x="${x.toFixed(1)}" y="${(baseY - bh).toFixed(1)}" width="${bw.toFixed(1)}" height="${bh.toFixed(1)}" rx="2" fill="${fill}"><title>${esc((ev.cloud_provider || "").toUpperCase())} ${esc(ev.operation || ev.path)} — Risk ${Number(ev.risk_score || 0).toFixed(0)} (${esc(act)})</title></rect>`;
  }).join("");

  return `
    <svg class="chart-svg" viewBox="0 0 ${w} ${h}">
      ${grid}
      ${bars}
      <line x1="${left}" y1="${thrY.toFixed(1)}" x2="${left + plotW}" y2="${thrY.toFixed(1)}" stroke="#cf222e" stroke-width="1.2" stroke-dasharray="4 3"/>
      <text x="${left + plotW - 2}" y="${(thrY - 4).toFixed(1)}" text-anchor="end" font-size="9.5" fill="#cf222e">Block Threshold (${threshold})</text>
      <text x="${left}" y="${h - 6}" font-size="10.5" fill="#59636e">Oldest (${pts.length} reqs shown)</text>
      <text x="${left + plotW}" y="${h - 6}" text-anchor="end" font-size="10.5" fill="#59636e">Latest Request</text>
    </svg>
  `;
}

function renderCloudDecisionChartSvg(events) {
  const counts = { aws: { a: 0, w: 0, b: 0 }, gcp: { a: 0, w: 0, b: 0 }, azure: { a: 0, w: 0, b: 0 }, web: { a: 0, w: 0, b: 0 } };
  for (const ev of (events || [])) {
    const cp = (ev.cloud_provider || "unknown").toLowerCase();
    const key = cp === "aws" || cp === "gcp" || cp === "azure" ? cp : "web";
    if (ev.action_taken === "blocked") counts[key].b += 1;
    else if (ev.action_taken === "alerted") counts[key].w += 1;
    else counts[key].a += 1;
  }
  const items = [
    { label: "AWS API", ...counts.aws },
    { label: "GCP API", ...counts.gcp },
    { label: "Azure API", ...counts.azure },
    { label: "Web App / HTTP", ...counts.web },
  ];
  const maxTotal = Math.max(1, ...items.map((it) => it.a + it.w + it.b));
  const w = 440;
  const h = 158;
  const labelW = 108;
  const barW = 265;
  const rowH = 30;
  const topPad = 16;

  const rows = items.map((it, idx) => {
    const y = topPad + idx * rowH;
    const tot = it.a + it.w + it.b;
    const aw = Math.round((it.a / maxTotal) * barW);
    const ww = Math.round((it.w / maxTotal) * barW);
    const bw = Math.round((it.b / maxTotal) * barW);
    return `
      <text x="2" y="${y + 15}" font-size="11.5" fill="#1f2328">${esc(it.label)}</text>
      <rect x="${labelW}" y="${y + 2}" width="${barW}" height="17" rx="3" fill="#f1f3f5"/>
      ${aw ? `<rect x="${labelW}" y="${y + 2}" width="${aw}" height="17" fill="var(--ok)"><title>Allowed: ${it.a}</title></rect>` : ""}
      ${ww ? `<rect x="${labelW + aw}" y="${y + 2}" width="${ww}" height="17" fill="#9a6700"><title>Alerted: ${it.w}</title></rect>` : ""}
      ${bw ? `<rect x="${labelW + aw + ww}" y="${y + 2}" width="${bw}" height="17" fill="#cf222e"><title>Blocked: ${it.b}</title></rect>` : ""}
      <text x="${labelW + barW + 8}" y="${y + 14.5}" font-size="11" fill="#59636e">${tot} (${it.w + it.b} hits)</text>
    `;
  }).join("");

  return `<svg class="chart-svg" viewBox="0 0 ${w} ${h}">${rows}</svg>`;
}

function downloadBlobFile(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

async function openOutcomeReportDrawer({ runId = "", ruleset = "baseline-v1", improved = "improved-v1", cloudProvider = "all" } = {}) {
  try {
    const qs = new URLSearchParams({ ruleset, improved });
    if (runId) qs.set("run_id", runId);
    if (cloudProvider && cloudProvider !== "all") qs.set("cloud_provider", cloudProvider);
    const rep = await api(`/api/reports/outcome?${qs.toString()}`);
    STATE.lastOutcomeReport = rep;
    const sum = rep.summary || {};
    const ov = sum.overall || {};
    const techs = Object.entries(sum.techniques || {}).map(([tid, r]) => ({
      label: tid,
      ratio: Number(r.detection_rate || 0),
      color: Number(r.detection_rate || 0) >= 0.8 ? "var(--ok)" : "#cf222e",
      meta: `${r.detected}/${r.valid} (${pct(r.detection_rate)})`,
    }));

    openDrawer(
      "ATTACK OUTCOMES REPORT",
      `${rep.cloud_provider === "all" ? "All Clouds" : String(rep.cloud_provider).toUpperCase()} · ${rep.run_id || "All Runs"}`,
      `
        <div class="form-grid">
          <div class="row-flex">
            <button type="button" class="btn btn-primary btn-sm" id="rep-dl-html">Download Printable HTML</button>
            <button type="button" class="btn btn-secondary btn-sm" id="rep-dl-md">Download Markdown (.md)</button>
            <button type="button" class="btn btn-secondary btn-sm" id="rep-dl-json">Download JSON</button>
          </div>
          <div class="grid grid-4">
            <div class="kpi"><div class="kpi-label">Detection Rate</div><div class="kpi-value mono">${pct(ov.detection_rate)}</div></div>
            <div class="kpi"><div class="kpi-label">Evasion Rate</div><div class="kpi-value mono">${pct(ov.evasion_rate)}</div></div>
            <div class="kpi"><div class="kpi-label">Valid / Run</div><div class="kpi-value mono">${ov.valid ?? 0} / ${ov.attempted ?? 0}</div></div>
            <div class="kpi"><div class="kpi-label">Evaded</div><div class="kpi-value mono">${ov.evaded ?? 0}</div></div>
          </div>
          <div class="card" style="padding:12px">
            <h4 class="card-title" style="margin-bottom:8px">Detection Rate by Technique</h4>
            ${renderBarChartSvg(techs, { targetRatio: 0.8, valueLabel: "Technique Detection" })}
          </div>
          <details class="fold" open>
            <summary>Markdown Summary Preview</summary>
            <pre class="terminal" style="max-height:360px">${esc(rep.markdown || "")}</pre>
          </details>
        </div>
      `
    );
    document.getElementById("rep-dl-html").onclick = () => downloadBlobFile(rep.html || "", `identity-shield-report-${rep.cloud_provider || "all"}.html`, "text/html");
    document.getElementById("rep-dl-md").onclick = () => downloadBlobFile(rep.markdown || "", `identity-shield-report-${rep.cloud_provider || "all"}.md`, "text/markdown");
    document.getElementById("rep-dl-json").onclick = () => downloadBlobFile(JSON.stringify(rep, null, 2), `identity-shield-report-${rep.cloud_provider || "all"}.json`, "application/json");
  } catch (err) {
    toast(err.message, "err");
  }
}

function toCamelEvent(snakeOp) {
  return String(snakeOp || "")
    .split("_")
    .filter(Boolean)
    .map((p) => (p === "vpcs" ? "Vpcs" : p === "db" ? "DB" : p.charAt(0).toUpperCase() + p.slice(1)))
    .join("");
}

function getApiToken() {
  const saved = sessionStorage.getItem("is_api_token") || "";
  if (saved) return saved;
  const meta = document.querySelector('meta[name="is-token"]');
  return meta ? (meta.getAttribute("content") || "").trim() : "";
}

function setApiToken(tok) {
  if (tok) sessionStorage.setItem("is_api_token", tok);
  else sessionStorage.removeItem("is_api_token");
}

function withTokenQuery(url) {
  const tok = getApiToken();
  if (!tok) return url;
  const sep = url.includes("?") ? "&" : "?";
  return `${url}${sep}token=${encodeURIComponent(tok)}`;
}

async function api(url, opts = {}) {
  const tok = getApiToken();
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (tok) headers["X-Identity-Shield-Token"] = tok;
  const res = await fetch(url, { headers, ...opts });
  const text = await res.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { raw: text };
  }
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

function toast(msg, kind = "ok") {
  const stack = document.getElementById("toast-stack");
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 4000);
}

function openDrawer(eyebrow, title, htmlBody) {
  document.getElementById("drawer-eyebrow").textContent = eyebrow;
  document.getElementById("drawer-title").textContent = title;
  document.getElementById("drawer-body").innerHTML = htmlBody;
  document.getElementById("drawer-backdrop").classList.remove("hidden");
  document.getElementById("detail-drawer").classList.remove("hidden");
}

function closeDrawer() {
  document.getElementById("drawer-backdrop").classList.add("hidden");
  document.getElementById("detail-drawer").classList.add("hidden");
}

/* ------------------------------------------------------------------ */
/* Reusable Editable ComboBox (Input + Clickable Dropdown Button)     */
/* ------------------------------------------------------------------ */

function comboHtml(id, value, options, { mono = false, placeholder = "", type = "text" } = {}) {
  const normalized = (options || []).map((opt) =>
    typeof opt === "string" ? { value: opt, hint: "" } : opt
  );
  COMBO_OPTIONS[id] = normalized;
  return `
    <div class="combo" data-combo="${esc(id)}">
      <input
        id="${esc(id)}"
        type="${esc(type)}"
        class="${mono ? "mono" : ""}"
        value="${esc(value ?? "")}"
        placeholder="${esc(placeholder)}"
        autocomplete="off"
      />
      <button type="button" class="combo-btn" data-combo-toggle="${esc(id)}" title="Choose option" aria-label="Show options">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="6 9 12 15 18 9"/></svg>
      </button>
      <div class="combo-menu hidden" id="combo-menu-${esc(id)}"></div>
    </div>
  `;
}

function setComboOptions(id, options) {
  COMBO_OPTIONS[id] = (options || []).map((opt) =>
    typeof opt === "string" ? { value: opt, hint: "" } : opt
  );
}

function renderComboMenu(id) {
  const menu = document.getElementById(`combo-menu-${id}`);
  if (!menu) return;
  const opts = COMBO_OPTIONS[id] || [];
  if (!opts.length) {
    menu.innerHTML = `<div class="small-text" style="padding:8px 10px">Type a custom value</div>`;
    return;
  }
  menu.innerHTML = opts
    .map(
      (opt) => `
      <button type="button" class="combo-opt" data-combo-pick="${esc(id)}" data-val="${esc(opt.value)}">
        <span class="combo-opt-val">${esc(opt.label || opt.value)}</span>
        ${opt.hint ? `<span class="combo-opt-hint">${esc(opt.hint)}</span>` : ""}
      </button>
    `
    )
    .join("");
  menu.querySelectorAll("[data-combo-pick]").forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      const input = document.getElementById(id);
      if (input) {
        input.value = btn.dataset.val;
        input.dispatchEvent(new Event("input", { bubbles: true }));
        input.dispatchEvent(new Event("change", { bubbles: true }));
      }
      menu.classList.add("hidden");
    };
  });
}

function closeAllCombos(exceptId = null) {
  document.querySelectorAll(".combo-menu").forEach((m) => {
    if (!exceptId || m.id !== `combo-menu-${exceptId}`) {
      m.classList.add("hidden");
    }
  });
}

function bindCombos(root) {
  root.querySelectorAll("[data-combo-toggle]").forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      const id = btn.dataset.comboToggle;
      const menu = document.getElementById(`combo-menu-${id}`);
      if (!menu) return;
      const willOpen = menu.classList.contains("hidden");
      closeAllCombos();
      if (willOpen) {
        renderComboMenu(id);
        menu.classList.remove("hidden");
      }
    };
  });
}

/* ------------------------------------------------------------------ */
/* Global State & Navigation                                          */
/* ------------------------------------------------------------------ */

async function refreshGlobalState() {
  STATE.app = await api("/api/state");
  updateHeaderAndSidebar();
}

function updateHeaderAndSidebar() {
  const s = STATE.app;
  if (!s) return;

  const db = s.db || {};
  document.getElementById("sidebar-db-counts").textContent =
    `${db.runs || 0} runs · ${db.events || 0} events`;
  const dot = document.getElementById("sidebar-db-dot");
  dot.className = db.exists ? (db.events > 0 || db.proxy_events > 0 ? "dot" : "dot warn") : "dot err";

  const conns = s.connections || {};
  const connAws = conns.aws || s.connection || {};
  const chipAws = document.getElementById("pill-aws");
  if (chipAws) {
    if (connAws.connected) {
      const descA = connAws.descriptor || {};
      const reg = descA.region || "";
      const roTag = descA.read_only_mode ? " · RO SIEM" : "";
      chipAws.className = "status-chip ok";
      chipAws.innerHTML = `<span class="dot"></span><span>AWS: ${esc(connAws.account_id)} (${esc(reg)})${roTag}</span>`;
    } else {
      chipAws.className = "status-chip warn";
      chipAws.innerHTML = `<span class="dot warn"></span><span>AWS: Offline</span>`;
    }
  }

  const connGcp = conns.gcp || {};
  const chipGcp = document.getElementById("pill-gcp");
  if (chipGcp) {
    if (connGcp.connected) {
      const id = connGcp.identity || {};
      const label = id.organization_id ? `org:${id.organization_id}` : (id.project_id || id.principal || "Connected");
      chipGcp.className = "status-chip ok";
      chipGcp.innerHTML = `<span class="dot"></span><span>GCP: ${esc(label)}</span>`;
    } else {
      chipGcp.className = "status-chip warn";
      chipGcp.innerHTML = `<span class="dot warn"></span><span>GCP: Offline</span>`;
    }
  }

  const connAz = conns.azure || {};
  const chipAz = document.getElementById("pill-azure");
  if (chipAz) {
    if (connAz.connected) {
      const id = connAz.identity || {};
      const label = (id.scope === "organization" && id.management_group_id)
        ? `org:${id.management_group_id}`
        : (id.subscription_id ? `sub:${String(id.subscription_id).slice(0, 8)}` : (id.tenant_id || "Connected"));
      chipAz.className = "status-chip ok";
      chipAz.innerHTML = `<span class="dot"></span><span>Azure: ${esc(label)}</span>`;
    } else {
      chipAz.className = "status-chip warn";
      chipAz.innerHTML = `<span class="dot warn"></span><span>Azure: Offline</span>`;
    }
  }

  const pStat = s.proxy_status || {};
  const chipProxy = document.getElementById("pill-proxy");
  if (chipProxy) {
    if (pStat.running) {
      const mode = (pStat.config || {}).mode || "observe";
      chipProxy.className = "status-chip ok";
      chipProxy.innerHTML = `<span class="dot"></span><span>Proxy: ${esc(pStat.host)}:${esc(pStat.port)} (${esc(mode)})</span>`;
    } else {
      const cnt = (pStat.stats || {}).total_events || 0;
      chipProxy.className = "status-chip";
      chipProxy.innerHTML = `<span class="dot muted"></span><span>Proxy: Stopped${cnt ? ` · ${cnt} reqs` : ""}</span>`;
    }
  }
}

function closeProxyStream() {
  if (STATE.proxyEventSource) {
    STATE.proxyEventSource.close();
    STATE.proxyEventSource = null;
  }
}

function setNavigationOpen(open) {
  const menu = document.getElementById("menu-toggle");
  document.getElementById("app-navigation").classList.toggle("nav-open", open);
  document.querySelector(".nav-scrim").hidden = !open;
  menu.setAttribute("aria-expanded", String(open));
  if (open) document.querySelector(".nav-item.active")?.focus();
}

async function navigate(view) {
  const menu = document.getElementById("menu-toggle");
  if (menu.getAttribute("aria-expanded") === "true") {
    setNavigationOpen(false);
    menu.focus();
  }
  document.getElementById("status-menu").open = false;
  window.scrollTo(0, 0);
  if (STATE.view === "proxy" && view !== "proxy") closeProxyStream();
  STATE.view = view;
  document.getElementById("topbar-title").textContent = VIEW_TITLES[view] || view;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    const current = btn.dataset.view === view;
    btn.classList.toggle("active", current);
    if (current) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  });
  await renderCurrentView();
}

async function renderCurrentView() {
  const root = document.getElementById("main-content");
  root.innerHTML = `<div class="muted-text">Loading...</div>`;
  try {
    if (!STATE.app) await refreshGlobalState();
    if (STATE.view !== "proxy") closeProxyStream();
    switch (STATE.view) {
      case "overview":
        await renderOverview(root);
        break;
      case "connections":
        await renderConnections(root);
        break;
      case "lab":
        await renderLab(root);
        break;
      case "attacks":
        await renderAttacks(root);
        break;
      case "variants":
        await renderVariants(root);
        break;
      case "campaigns":
        await renderCampaigns(root);
        break;
      case "proxy":
        await renderProxy(root);
        break;
      case "rules":
        await renderRules(root);
        break;
      case "logs":
        await renderLogs(root);
        break;
      case "cli":
        renderCli(root);
        break;
    }
    bindCombos(root);
    bindNavigationClicks(root);
  } catch (err) {
    if (err.status === 401) {
      root.innerHTML = `
        <div class="empty-box" style="max-width:440px;margin:40px auto">
          <h3 style="margin:0 0 8px">Access Token Required</h3>
          <p class="small-text" style="margin:0 0 14px">Enter the token printed by the Identity Shield server.</p>
          <div class="row-flex" style="justify-content:center">
            <input type="password" id="unlock-token" class="mono" placeholder="Paste access token..." style="max-width:260px" />
            <button type="button" class="btn btn-primary" id="btn-unlock">Unlock</button>
          </div>
        </div>
      `;
      document.getElementById("btn-unlock").onclick = async () => {
        const tok = document.getElementById("unlock-token").value.trim();
        try {
          await api("/api/auth/verify", { method: "POST", body: JSON.stringify({ token: tok }) });
          setApiToken(tok);
          await refreshGlobalState();
          await renderCurrentView();
        } catch (e) {
          toast(e.message, "err");
        }
      };
      return;
    }
    root.innerHTML = `<div class="notice err">${esc(err.message)}</div>`;
  }
}

/* ------------------------------------------------------------------ */
/* 1. Overview                                                        */
/* ------------------------------------------------------------------ */

const tallOverview = window.matchMedia("(min-width: 821px) and (min-height: 850px)");

function updateTechniqueRows() {
  const toggle = document.getElementById("toggle-techniques");
  if (!toggle) return;
  const rows = document.getElementById("coverage-rows").rows;
  const limit = tallOverview.matches ? 10 : 5;
  const expanded = toggle.getAttribute("aria-expanded") === "true";
  Array.from(rows).forEach((row, index) => { row.hidden = !expanded && index >= limit; });
  toggle.hidden = rows.length <= limit;
  toggle.textContent = expanded ? "Show fewer techniques" : `Show all ${rows.length} techniques`;
}

async function renderOverview(root) {
  const db = STATE.app.db || {};
  const isEmpty = !db.runs && !db.events;
  const cloud = STATE.overviewCloud;
  const runId = STATE.selectedRunId;
  const ruleset = STATE.selectedRuleset;
  const qs = new URLSearchParams({ ruleset });
  if (runId) qs.set("run_id", runId);
  if (cloud !== "all") qs.set("cloud_provider", cloud);
  const a = await api(`/api/analytics?${qs}`);
  if (STATE.view !== "overview" || runId !== STATE.selectedRunId ||
      ruleset !== STATE.selectedRuleset || cloud !== STATE.overviewCloud) return;

  const summary = a.summary || {};
  const overall = summary.overall || {};
  const gates = a.gates || {};
  const minGate = gates.detection_rate?.threshold ?? 0.8;
  const fa = a.false_alarms || {};
  const prov = summary.provenance || {};
  const counts = a.cloud_event_counts || {};
  const cloudNames = { all: "All clouds", aws: "AWS", gcp: "GCP", azure: "Azure" };
  const number = value => Number(value || 0).toLocaleString();
  const option = (value, label, current) =>
    `<option value="${esc(value)}" ${value === current ? "selected" : ""}>${esc(label)}</option>`;
  const techniques = Object.entries(summary.techniques || {});
  const techniqueNames = new Map((a.trials || []).map(t => [t.technique_id, t.technique_name]));
  const source = [
    prov.synthetic_trials ? `${number(prov.synthetic_trials)} synthetic` : "",
    prov.live_trials ? `${number(prov.live_trials)} live` : "",
  ].filter(Boolean).join(" · ");
  const filterText = [cloudNames[cloud], a.ruleset || ruleset, runId || "All runs"].join(" / ");
  const filterOpen = root.querySelector("#overview-filters")?.open;
  const focusedFilter = document.activeElement?.closest("#overview-filters select")?.id;

  const filters = `
    <details class="overview-filters" id="overview-filters" ${filterOpen ? "open" : ""}>
      <summary>Filters</summary>
      <div class="filter-fields">
        <label class="field">Cloud<select id="analytics-cloud">${Object.entries(cloudNames).map(([v, l]) => option(v, l, cloud)).join("")}</select></label>
        <label class="field">Ruleset<select id="analytics-ruleset">${(a.available_rulesets?.length ? a.available_rulesets : [ruleset]).map(v => option(v, v, a.ruleset || ruleset)).join("")}</select></label>
        <label class="field">Run<select id="analytics-run">${option("", "All runs", runId)}${(db.run_list || []).map(r => option(r.run_id, `${r.run_id} (${r.synthetic ? "synthetic" : "live"})`, runId)).join("")}</select></label>
      </div>
    </details>`;

  const metrics = `
    <dl class="summary-metrics">
      <div><dt>Detection rate</dt><dd>${overall.valid ? pct(overall.detection_rate) : "—"}</dd>
        <small>${overall.valid ? `${number(overall.detected)} of ${number(overall.valid)} trials detected` : "Awaiting valid trials"}</small></div>
      <div><dt>Valid trials</dt><dd>${number(overall.valid)}</dd>
        <small>${number(overall.invalid_or_unverified)} invalid or unverified</small></div>
      <div><dt>False alarm rate</dt><dd>${fa.trials ? pct(fa.rate) : "—"}</dd>
        <small>${fa.trials ? `${number(fa.alerted)} of ${number(fa.trials)} benign trials` : "No benign trials"}${cloud !== "all" ? " · All clouds" : ""}</small></div>
    </dl>`;

  const coverageRow = ([id, row]) => {
    const name = techniqueNames.get(id);
    const rate = row.valid ? pct(row.detection_rate) : "—";
    return `<tr>
      <td><button class="technique-link" data-inspect-tech="${esc(id)}">${esc(name || id)}</button>${name ? `<small>${esc(id)}</small>` : ""}</td>
      <td class="technique-id">${esc(id)}</td>
      <td>${number(row.detected)} / ${number(row.valid)}</td>
      <td><div class="rate-cell"><span class="rate-track" aria-hidden="true"><span style="width:${pct(row.detection_rate)}"></span></span><span class="rate-value">${rate}</span></div></td>
    </tr>`;
  };
  const coverage = `
    <section class="overview-section">
      <div class="section-heading"><h2>Technique coverage</h2><span class="section-note">${number(techniques.length)} techniques</span></div>
      ${techniques.length ? `
        <div class="coverage-scroll"><table class="coverage-table">
          <thead><tr><th scope="col">Technique</th><th scope="col" class="technique-id">Technique ID</th><th scope="col">Detected / valid</th><th scope="col">Detection rate</th></tr></thead>
          <tbody id="coverage-rows">${techniques.map(coverageRow).join("")}</tbody>
        </table></div>
        <button class="text-button" id="toggle-techniques" aria-expanded="false" aria-controls="coverage-rows" hidden>Show all techniques</button>`
        : `<p class="empty-note">No campaign trials match this selection.${db.events ? ` <button class="text-button inline" data-goto="logs">View collected logs</button>` : ""}</p>`}
    </section>`;

  const factorRows = Object.entries(summary.factor_levels || {}).flatMap(([factor, levels]) =>
    Object.entries(levels).map(([level, row]) => ({ factor, level, ...row }))
  ).sort((x, y) => y.evasion_rate - x.evasion_rate);
  const paired = a.paired;
  const advanced = `<details class="overview-detail">
    <summary>Detailed analysis</summary>
    <div class="detail-content">
      <section><h3>Thresholds</h3><dl class="data-list">
        <div><dt>Detection target</dt><dd>At least ${pct(minGate)}</dd></div>
        <div><dt>False alarm limit</dt><dd>At most ${pct(gates.false_alarm_rate?.threshold)}</dd></div>
        <div><dt>Ingest latency, p95${cloud !== "all" ? " · All clouds" : ""}</dt><dd>${gates.ingest_latency_ms?.actual == null ? "No live timings" : `${number(Math.round(gates.ingest_latency_ms.actual))} ms`} · Target ≤ ${number(gates.ingest_latency_ms?.threshold)} ms</dd></div>
      </dl></section>
      ${paired?.pairs ? `<section><h3>Ruleset comparison</h3>
        <p class="section-note">${number(paired.pairs)} paired trials · McNemar p = ${esc(Number(paired.mcnemar.p_value).toPrecision(3))}</p>
        <dl class="data-list">
          <div><dt>${esc(paired.baseline_ruleset)}</dt><dd>${pct(paired.baseline_detection_rate)}</dd></div>
          <div><dt>${esc(paired.improved_ruleset)}</dt><dd>${pct(paired.improved_detection_rate)}</dd></div>
          <div><dt>Change in detection</dt><dd>${paired.delta > 0 ? "+" : ""}${(paired.delta * 100).toFixed(1)} percentage points</dd></div>
        </dl></section>` : ""}
      ${factorRows.length ? `<section><h3>Misses by variant factor</h3>
        <div class="table-wrap factor-table"><table><thead><tr><th>Factor</th><th>Level</th><th>Detected / valid</th><th>Miss rate</th></tr></thead>
        <tbody>${factorRows.map(r => `<tr><td>${esc(r.factor)}</td><td>${esc(r.level)}</td><td>${number(r.detected)} / ${number(r.n)}</td><td>${pct(r.evasion_rate)}</td></tr>`).join("")}</tbody></table></div></section>` : ""}
      <div><button class="btn btn-secondary" id="btn-export-analytics">Export analytics JSON</button></div>
    </div>
  </details>`;

  const activity = `<details class="overview-detail">
    <summary>Workspace activity</summary>
    <div class="detail-content"><dl class="data-list">
      ${["aws", "gcp", "azure"].map(v => `<div><dt>${cloudNames[v]} events</dt><dd>${number(counts[v])}</dd></div>`).join("")}
      <div><dt>Rule alerts</dt><dd>${number(db.alerts)}</dd></div>
      <div><dt>Behavioral alerts</dt><dd>${number(db.dynamic_alerts)}</dd></div>
    </dl><div class="row-flex">
      <button class="btn btn-secondary" data-goto="logs">View logs</button>
      ${STATE.app.connections?.gcp?.connected ? `<button class="btn btn-secondary" id="btn-ov-live-gcp">Pull GCP logs</button>` : ""}
    </div></div></details>`;

  root.innerHTML = `<div class="overview-page">
    ${isEmpty ? `<section class="overview-empty">
      <h2>No campaign results yet</h2>
      <p>Run an offline sample to see detection coverage, or connect a cloud account to collect audit logs.</p>
      <form id="sample-form" class="sample-form">
        <label class="field">Sample cloud<select name="technique">
          <option value="T1530">AWS</option><option value="T1530.GCP01">GCP</option><option value="T1555.AZ06">Azure</option>
        </select></label>
        <button class="btn btn-primary" type="submit">Run offline sample</button>
        <button class="text-button inline" type="button" data-goto="connections">Connect a cloud</button>
      </form></section>` : `
      <section class="overview-section">
        <div class="section-heading"><div><h2>Detection summary</h2><p class="scope-line">${esc(filterText)}${source ? ` · ${esc(source)} trials` : ""}</p></div>
          <div class="overview-actions">${filters}<button class="btn btn-primary" id="btn-ov-report">View report</button></div>
        </div>${metrics}
      </section>
      ${coverage}
      ${advanced}`}
    ${activity}
  </div>`;

  bindNavigationClicks(root);
  if (focusedFilter) document.getElementById(focusedFilter)?.focus();
  const filterFields = { "analytics-cloud": "overviewCloud", "analytics-ruleset": "selectedRuleset", "analytics-run": "selectedRunId" };
  for (const [id, key] of Object.entries(filterFields)) {
    const field = document.getElementById(id);
    if (field) field.onchange = () => {
      STATE[key] = field.value;
      renderOverview(root).catch(err => toast(err.message, "err"));
    };
  }
  const all = document.getElementById("toggle-techniques");
  if (all) {
    updateTechniqueRows();
    all.onclick = () => {
      all.setAttribute("aria-expanded", String(all.getAttribute("aria-expanded") !== "true"));
      updateTechniqueRows();
    };
  }
  root.querySelectorAll("[data-inspect-tech]").forEach(btn => {
    btn.onclick = () => {
      const id = btn.dataset.inspectTech;
      openDrawer("Technique metrics", techniqueNames.get(id) || id,
        `<pre class="terminal">${esc(JSON.stringify(summary.techniques[id], null, 2))}</pre>`);
    };
  });
  const report = document.getElementById("btn-ov-report");
  if (report) report.onclick = () => openOutcomeReportDrawer({ runId, ruleset: a.ruleset, improved: a.compare_target, cloudProvider: cloud });
  const download = document.getElementById("btn-export-analytics");
  if (download) download.onclick = () => downloadBlobFile(JSON.stringify(a, null, 2), `identity-shield-${a.ruleset}.json`, "application/json");
  const sample = document.getElementById("sample-form");
  if (sample) sample.onsubmit = async e => {
    e.preventDefault();
    const button = sample.querySelector("[type=submit]");
    button.disabled = true;
    const technique = sample.elements.technique.value;
    try {
      const job = await api("/api/campaigns/run", { method: "POST", body: JSON.stringify({
        synthetic: true, techniques: [technique], ruleset: technique === "T1530" ? "baseline-v1" : "multicloud-v1",
        sets: ["baseline", "ofat", "pairwise"],
      }) });
      await navigate("campaigns");
      attachJobStream(job.job_id);
    } catch (err) { toast(err.message, "err"); }
    finally { button.disabled = false; }
  };
  const pull = document.getElementById("btn-ov-live-gcp");
  if (pull) pull.onclick = async () => {
    pull.disabled = true;
    try {
      const out = await api("/api/clouds/pull", { method: "POST", body: JSON.stringify({ cloud_provider: "gcp", hours: 24, replay_rules: true }) });
      await refreshGlobalState();
      toast(`Pulled ${number(out.total_ingested)} GCP events`);
      if (STATE.view === "overview") await renderOverview(root);
    } catch (err) { toast(err.message, "err"); }
    finally { pull.disabled = false; }
  };
}

/* ------------------------------------------------------------------ */
/* 2. Connections                                                     */
/* ------------------------------------------------------------------ */

async function renderConnections(root) {
  if (!STATE.templatesData) STATE.templatesData = (await api("/api/connect/templates")).templates;
  const conns = STATE.app.connections || {};
  const connAws = conns.aws || STATE.app.connection || {};
  const connGcp = conns.gcp || {};
  const connAz = conns.azure || {};
  const descAws = connAws.descriptor || {};
  const descGcp = connGcp.descriptor || {};
  const descAz = connAz.descriptor || {};
  const cloudProfiles = STATE.app.cloud_profiles || {};
  const db = STATE.app.db || {};
  const stor = STATE.app.storage || {};
  const sizeKb = ((db.size_bytes || 0) / 1024).toFixed(1);
  const profiles = Array.from(new Set([...(cloudProfiles.aws || STATE.app.profiles || []), "default", "lab", "dev", "prod"]));
  const gcpProjects = Array.from(
    new Set([...(cloudProfiles.gcp || []).map((c) => c.project).filter(Boolean), ...(descGcp.project_id ? [descGcp.project_id] : [])])
  ).map((p) => ({ value: p, hint: "gcloud" }));
  const gcpConfigs = (cloudProfiles.gcp || []).map((c) => ({ value: c.name, hint: c.project || c.account || "gcloud" }));
  const azSubs = (cloudProfiles.azure || []).map((s) => ({ value: s.id, label: s.name || s.id, hint: s.tenant_id ? s.tenant_id.slice(0, 8) : "az" }));
  const rolePresets = descAws.role_arn
    ? [descAws.role_arn, "arn:aws:iam::123456789012:role/IdentityShieldExecutionRole"]
    : ["arn:aws:iam::123456789012:role/IdentityShieldExecutionRole"];

  const templateFiles = () => Object.entries(STATE.templatesData[STATE.templateTab]?.files || {})
    .map(
      ([fname, content]) => `
      <div style="margin-bottom:12px">
        <div class="space-between" style="margin-bottom:6px">
          <span class="mono"><strong>${esc(fname)}</strong></span>
          <button type="button" class="btn btn-secondary btn-sm" data-copy="${esc(content)}">Copy</button>
        </div>
        <pre class="terminal" style="max-height:200px">${esc(content)}</pre>
      </div>
    `
    )
    .join("");

  const activeCloud = STATE.connCloud || "aws";
  let leftCard = "";
  let rightCard = "";

  if (activeCloud === "aws") {
    leftCard = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Connect AWS</h3>
          <span class="badge ${connAws.connected ? "ok" : "warn"}">${connAws.connected ? "Connected" : "Disconnected"}</span>
        </div>
        <div class="form-grid">
          <div class="field">
            <label>Authentication Method</label>
            <select id="conn-mode">
              <option value="profile" ${STATE.connMode === "profile" ? "selected" : ""}>Local AWS CLI / SSO Profile</option>
              <option value="assume_role" ${STATE.connMode === "assume_role" ? "selected" : ""}>Client IAM Role / Org Cross-Account (STS AssumeRole)</option>
              <option value="env_default" ${STATE.connMode === "env_default" ? "selected" : ""}>Ambient Env / OIDC Web Identity / Host Role</option>
              <option value="in_memory" ${STATE.connMode === "in_memory" ? "selected" : ""}>Temporary Keys (Session RAM Only)</option>
            </select>
          </div>
          <div class="grid grid-2">
            <div class="field">
              <label>AWS Region</label>
              ${comboHtml("conn-region", descAws.region || "eu-west-1", AWS_REGIONS)}
            </div>
            <div class="field">
              <label>Scope</label>
              <select id="conn-scope">
                <option value="single_account" ${descAws.scope === "single_account" ? "selected" : ""}>Single Account</option>
                <option value="organization" ${descAws.scope === "organization" ? "selected" : ""}>AWS Organization</option>
              </select>
            </div>
          </div>
          ${STATE.connMode === "profile"
      ? `<div class="field"><label>AWS Profile</label>${comboHtml("conn-profile", descAws.profile_name || "", profiles)}</div>`
      : STATE.connMode === "assume_role"
        ? `
          <div class="field"><label>Target Role ARN</label>${comboHtml("conn-role-arn", descAws.role_arn || "", rolePresets)}</div>
          <div class="grid grid-2">
            <div class="field"><label>Base Profile</label>${comboHtml("conn-profile", descAws.profile_name || "", profiles)}</div>
            <div class="field"><label>External ID</label>${comboHtml("conn-external-id", descAws.external_id || "", ["identity-shield-ext"])}</div>
          </div>`
        : STATE.connMode === "env_default"
          ? `<div class="notice info">Uses active process environment credentials (AWS_ACCESS_KEY_ID, AWS_WEB_IDENTITY_TOKEN_FILE, or host IAM role).</div>`
          : `
            <div class="notice warn">Keys stay in backend memory for this session only and are never saved to disk.</div>
            <div class="field"><label>Access Key ID</label><input class="mono" type="password" id="conn-ak" /></div>
            <div class="field"><label>Secret Access Key</label><input class="mono" type="password" id="conn-sk" /></div>
            <div class="field"><label>Session Token (Optional)</label><input class="mono" type="password" id="conn-st" /></div>`
    }
          <div class="field">
            <label class="check-pill">
              <input type="checkbox" id="conn-readonly" ${(descAws.read_only_mode || descAws.scope === "organization") ? "checked" : ""} />
              <span>Read-Only SIEM Mode (Block Live Attacks &amp; Terraform Apply — Recommended for Org / Prod)</span>
            </label>
          </div>
          <div class="row-flex" style="margin-top:4px">
            <button type="button" class="btn btn-primary" id="btn-test-connect">Connect &amp; Verify AWS</button>
            ${connAws.connected ? `<button type="button" class="btn btn-secondary" id="btn-disconnect">Disconnect</button>` : ""}
          </div>
        </div>
      </div>`;
    rightCard = `
      <div class="card">
        <div class="card-header"><h3 class="card-title">AWS Session Identity</h3></div>
        ${connAws.connected
      ? `
          <div class="table-wrap" style="margin-bottom:14px">
            <table><tbody>
              <tr><th>Account ID</th><td class="mono">${esc(connAws.account_id)}</td></tr>
              <tr><th>Caller ARN</th><td class="mono">${esc(connAws.caller_arn)}</td></tr>
              <tr><th>Guardrail Mode</th><td><span class="badge ${descAws.read_only_mode ? "ok" : "warn"}">${descAws.read_only_mode ? "Read-Only SIEM (Safe)" : "Sandbox Mode (Writes Allowed)"}</span></td></tr>
              <tr><th>Org Status</th><td>${esc((connAws.classification || {}).organization_status || "unknown")}</td></tr>
              <tr><th>Effective Scope</th><td>${esc((connAws.classification || {}).effective_scope)}</td></tr>
            </tbody></table>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-secondary" data-goto="logs">Pull CloudTrail SIEM Logs →</button>
            <button type="button" class="btn btn-secondary" data-goto="lab">Lab Resources →</button>
          </div>`
      : `<div class="muted-text" style="padding:18px 0">AWS is not connected. Select an authentication method and click Connect &amp; Verify AWS.</div>`
    }
      </div>`;
  } else if (activeCloud === "gcp") {
    const gid = connGcp.identity || {};
    leftCard = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Connect Google Cloud (GCP)</h3>
          <span class="badge ${connGcp.connected ? "ok" : "warn"}">${connGcp.connected ? "Connected" : "Disconnected"}</span>
        </div>
        <div class="form-grid">
          <div class="field">
            <label>Authentication Method</label>
            <select id="gcp-conn-mode">
              <option value="gcloud_adc" ${STATE.gcpConnMode === "gcloud_adc" ? "selected" : ""}>Local gcloud CLI / Application Default Credentials (ADC)</option>
              <option value="impersonate_sa" ${STATE.gcpConnMode === "impersonate_sa" ? "selected" : ""}>Service Account Impersonation (IAM Credentials API)</option>
              <option value="service_account_json" ${STATE.gcpConnMode === "service_account_json" ? "selected" : ""}>Service Account Key JSON (Session RAM Only)</option>
              <option value="workload_identity" ${STATE.gcpConnMode === "workload_identity" ? "selected" : ""}>Workload Identity Federation (External OIDC -> STS)</option>
              <option value="in_memory_token" ${STATE.gcpConnMode === "in_memory_token" ? "selected" : ""}>OAuth 2.0 Bearer Access Token (Session RAM Only)</option>
            </select>
          </div>
          <div class="grid grid-2">
            <div class="field">
              <label>Scope</label>
              <select id="gcp-scope">
                <option value="single_project" ${descGcp.scope === "single_project" ? "selected" : ""}>Single Project / User</option>
                <option value="organization" ${descGcp.scope === "organization" ? "selected" : ""}>Whole GCP Organization</option>
              </select>
            </div>
            <div class="field">
              <label>Default Region</label>
              ${comboHtml("gcp-region", descGcp.region || "us-central1", GCP_REGIONS)}
            </div>
          </div>
          <div class="grid grid-2">
            <div class="field">
              <label>Project ID (Optional if auto-discovered)</label>
              ${comboHtml("gcp-project-id", descGcp.project_id || "", gcpProjects)}
            </div>
            <div class="field">
              <label>Organization ID (For Org SIEM)</label>
              <input id="gcp-org-id" value="${esc(descGcp.organization_id || "")}" />
            </div>
          </div>
          ${STATE.gcpConnMode === "gcloud_adc"
      ? `<div class="field"><label>gcloud Configuration (Optional)</label>${comboHtml("gcp-gcloud-cfg", descGcp.gcloud_config || "", gcpConfigs)}</div>`
      : STATE.gcpConnMode === "impersonate_sa"
        ? `<div class="field"><label>Target Service Account Email</label><input id="gcp-sa-email" value="${esc(descGcp.service_account || "")}" /></div>`
        : STATE.gcpConnMode === "service_account_json"
          ? `<div class="notice warn">Service account private key stays in backend RAM only and is never written to SQLite or disk.</div><div class="field"><label>Service Account Key JSON</label><textarea class="code-editor" id="gcp-sa-json" rows="4"></textarea></div>`
          : STATE.gcpConnMode === "workload_identity"
            ? `<div class="field"><label>WIF Provider Audience</label><input id="gcp-wif-aud" /></div><div class="field"><label>External OIDC Subject Token (RAM Only)</label><input type="password" id="gcp-wif-tok" /></div>`
            : `<div class="notice warn">OAuth token stays in backend memory for this session only.</div><div class="field"><label>GCP OAuth Access Token</label><input type="password" id="gcp-token" /></div>`
    }
          <div class="field">
            <label class="check-pill">
              <input type="checkbox" id="gcp-readonly" ${(descGcp.read_only_mode && descGcp.scope === "organization") || descGcp.read_only_mode === true ? "checked" : ""} />
              <span>Read-Only SIEM Mode (Uncheck on a test sandbox project to run Live GCP Variants)</span>
            </label>
          </div>
          <div class="row-flex" style="margin-top:4px">
            <button type="button" class="btn btn-primary" id="btn-gcp-connect">Connect &amp; Verify GCP</button>
            ${connGcp.connected ? `<button type="button" class="btn btn-secondary" id="btn-gcp-disconnect">Disconnect</button>` : ""}
          </div>
        </div>
      </div>`;
    rightCard = `
      <div class="card">
        <div class="card-header"><h3 class="card-title">GCP Session Identity</h3></div>
        ${connGcp.connected
      ? `
          <div class="table-wrap" style="margin-bottom:14px">
            <table><tbody>
              <tr><th>Verified Principal</th><td class="mono">${esc(gid.principal)}</td></tr>
              <tr><th>Project ID</th><td class="mono">${esc(gid.project_id || "-")}</td></tr>
              <tr><th>Guardrail Mode</th><td><span class="badge ${descGcp.read_only_mode ? "ok" : "warn"}">${descGcp.read_only_mode ? "Read-Only SIEM (Safe)" : "Sandbox Mode (Live Variants Ready)"}</span></td></tr>
              <tr><th>Organization ID</th><td class="mono">${esc(gid.organization_id || "-")}</td></tr>
              <tr><th>Effective Scope</th><td>${esc(gid.effective_scope)} (${esc(gid.verified_via)})</td></tr>
              <tr><th>Accessible Projects</th><td class="mono">${esc(gid.projects_accessible || 0)}</td></tr>
            </tbody></table>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-secondary" data-goto="logs">Pull GCP Cloud Audit SIEM Logs →</button>
            <button type="button" class="btn btn-secondary" data-goto="lab">GCP Asset Census →</button>
          </div>`
      : `<div class="muted-text" style="padding:18px 0">GCP is not connected. Choose local gcloud/ADC, impersonation, SA JSON, Workload Identity, or OAuth token and verify.</div>`
    }
      </div>`;
  } else {
    const aid = connAz.identity || {};
    leftCard = `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Connect Microsoft Azure / Entra ID</h3>
          <span class="badge ${connAz.connected ? "ok" : "warn"}">${connAz.connected ? "Connected" : "Disconnected"}</span>
        </div>
        <div class="form-grid">
          <div class="field">
            <label>Authentication Method</label>
            <select id="az-conn-mode">
              <option value="az_cli" ${STATE.azureConnMode === "az_cli" ? "selected" : ""}>Local Azure CLI (az login · ARM + Graph)</option>
              <option value="service_principal" ${STATE.azureConnMode === "service_principal" ? "selected" : ""}>Entra App Service Principal (Client Secret in RAM)</option>
              <option value="oidc_federated" ${STATE.azureConnMode === "oidc_federated" ? "selected" : ""}>Entra Workload Identity / OIDC Client Assertion</option>
              <option value="managed_identity" ${STATE.azureConnMode === "managed_identity" ? "selected" : ""}>Azure Managed Identity (Hosted VM / AKS)</option>
              <option value="in_memory_token" ${STATE.azureConnMode === "in_memory_token" ? "selected" : ""}>ARM / Entra Bearer Token(s) (Session RAM Only)</option>
            </select>
          </div>
          <div class="grid grid-2">
            <div class="field">
              <label>Scope</label>
              <select id="az-scope">
                <option value="single_subscription" ${descAz.scope === "single_subscription" ? "selected" : ""}>Single Subscription / User</option>
                <option value="organization" ${descAz.scope === "organization" ? "selected" : ""}>Whole Entra Tenant / Management Group Org</option>
              </select>
            </div>
            <div class="field">
              <label>Azure Location</label>
              ${comboHtml("az-location", descAz.location || "eastus", AZURE_LOCATIONS)}
            </div>
          </div>
          <div class="grid grid-2">
            <div class="field">
              <label>Subscription ID (Optional for az_cli/org)</label>
              ${comboHtml("az-sub-id", descAz.subscription_id || "", azSubs)}
            </div>
            <div class="field">
              <label>Management Group ID (For Org SIEM)</label>
              <input id="az-mg-id" value="${esc(descAz.management_group_id || "")}" />
            </div>
          </div>
          ${STATE.azureConnMode === "az_cli"
      ? `<div class="notice info">Reads live ARM &amp; Microsoft Graph tokens directly from your signed-in Azure CLI ('az') without touching disk secrets.</div>`
      : STATE.azureConnMode === "service_principal"
        ? `
          <div class="grid grid-2">
            <div class="field"><label>Entra Tenant ID</label><input class="mono" id="az-tenant-id" value="${esc(descAz.tenant_id || "")}" placeholder="tenant-guid" /></div>
            <div class="field"><label>App Client ID</label><input class="mono" id="az-client-id" value="${esc(descAz.client_id || "")}" placeholder="client-guid" /></div>
          </div>
          <div class="field"><label>Client Secret (RAM Only)</label><input class="mono" type="password" id="az-client-secret" /></div>`
        : STATE.azureConnMode === "oidc_federated"
          ? `
            <div class="grid grid-2">
              <div class="field"><label>Entra Tenant ID</label><input class="mono" id="az-tenant-id" value="${esc(descAz.tenant_id || "")}" /></div>
              <div class="field"><label>App Client ID</label><input class="mono" id="az-client-id" value="${esc(descAz.client_id || "")}" /></div>
            </div>
            <div class="field"><label>Federated OIDC JWT Assertion (RAM Only)</label><input class="mono" type="password" id="az-fed-token" /></div>`
          : STATE.azureConnMode === "managed_identity"
            ? `<div class="field"><label>User-Assigned Client ID (Optional)</label><input class="mono" id="az-client-id" value="${esc(descAz.client_id || "")}" placeholder="Leave blank for system-assigned IMDS" /></div>`
            : `
              <div class="notice warn">Bearer tokens stay in backend memory only and are verified live against Azure ARM.</div>
              <div class="field"><label>Azure ARM Access Token (management.azure.com)</label><input class="mono" type="password" id="az-token" /></div>
              <div class="field"><label>Entra Microsoft Graph Token (Optional · AuditLog.Read.All)</label><input class="mono" type="password" id="az-graph-token" /></div>`
    }
          <div class="field">
            <label class="check-pill">
              <input type="checkbox" id="az-readonly" ${(descAz.read_only_mode && descAz.scope === "organization") || descAz.read_only_mode === true ? "checked" : ""} />
              <span>Read-Only SIEM Mode (Uncheck on a test sandbox subscription to run Live Azure Variants)</span>
            </label>
          </div>
          <div class="row-flex" style="margin-top:4px">
            <button type="button" class="btn btn-primary" id="btn-az-connect">Connect &amp; Verify Azure</button>
            ${connAz.connected ? `<button type="button" class="btn btn-secondary" id="btn-az-disconnect">Disconnect</button>` : ""}
          </div>
        </div>
      </div>`;
    rightCard = `
      <div class="card">
        <div class="card-header"><h3 class="card-title">Azure &amp; Entra Session Identity</h3></div>
        ${connAz.connected
      ? `
          <div class="table-wrap" style="margin-bottom:14px">
            <table><tbody>
              <tr><th>Verified Principal</th><td class="mono">${esc(aid.principal)}</td></tr>
              <tr><th>Tenant ID</th><td class="mono">${esc(aid.tenant_id || "-")}</td></tr>
              <tr><th>Guardrail Mode</th><td><span class="badge ${descAz.read_only_mode ? "ok" : "warn"}">${descAz.read_only_mode ? "Read-Only SIEM (Safe)" : "Sandbox Mode (Live Variants Ready)"}</span></td></tr>
              <tr><th>Subscription ID</th><td class="mono">${esc(aid.subscription_id || "-")}</td></tr>
              <tr><th>Effective Scope</th><td>${esc(aid.effective_scope)}</td></tr>
              <tr><th>Subscriptions / MGs</th><td class="mono">${esc(aid.subscriptions_accessible || 0)} subs · ${esc(aid.management_groups_accessible || 0)} MGs</td></tr>
              <tr><th>Entra Graph Logs</th><td><span class="badge ${aid.has_graph_token ? "ok" : "warn"}">${aid.has_graph_token ? "Enabled" : "ARM Only"}</span></td></tr>
            </tbody></table>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-secondary" data-goto="logs">Pull Azure Activity &amp; Entra Logs →</button>
            <button type="button" class="btn btn-secondary" data-goto="lab">Azure Asset Census →</button>
          </div>`
      : `<div class="muted-text" style="padding:18px 0">Azure is not connected. Choose Azure CLI, Entra Service Principal, OIDC Federated, Managed Identity, or ARM Bearer Token and verify.</div>`
    }
      </div>`;
  }

  const providers = [["aws", "Amazon Web Services", connAws], ["gcp", "Google Cloud (GCP)", connGcp], ["azure", "Microsoft Azure", connAz]];
  const connected = providers.find(([key]) => key === activeCloud)[2].connected;
  root.innerHTML = `
    <div class="connections-layout">
      <nav class="provider-list" aria-label="Cloud providers">
        <h2>Cloud providers</h2>
        ${providers.map(([key, label, session]) => `<button type="button" class="subtab provider-choice ${activeCloud === key ? "active" : ""}" data-conn-cloud="${key}" aria-pressed="${activeCloud === key}"><span>${label}</span><small>${session.connected ? "Connected" : "Disconnected"}</small></button>`).join("")}
      </nav>
      <div class="connection-settings">
        ${leftCard}
        ${connected ? rightCard : ""}
        <p class="connection-note">Session credentials are held in memory.</p>
        <details class="connection-option">
          <summary>Database and telemetry archives</summary>
          <div class="option-body">
            <p class="small-text">${db.linked_custom_db ? "Custom" : "Local"} database · ${sizeKb} KB</p>
        <div class="grid grid-2" style="gap:12px">
          <div class="field">
            <label>Database File Path</label>
            ${comboHtml("stor-db-path", stor.db_path || "", [
      { value: "", label: "(Default Local DB)", hint: "data/identity_shield.db" },
      { value: "data/org-prod-shield.db", hint: "Custom DB File" },
    ])}
          </div>
          <div class="field">
            <label>Proxy Retention Cap</label>
            ${comboHtml("stor-max-px", stor.max_proxy_events ?? 50000, [
      { value: "5000", hint: "5k" },
      { value: "50000", hint: "50k" },
      { value: "250000", hint: "250k" },
      { value: "0", hint: "Unlimited" },
    ], { type: "number" })}
          </div>
          <div class="field">
            <label>AWS S3 Archive Bucket (Optional)</label>
            <input id="stor-s3-bucket" value="${esc(stor.archive_s3_bucket || "")}" />
          </div>
          <div class="field">
            <label>GCP GCS Archive Bucket (Optional)</label>
            <input id="stor-gcs-bucket" value="${esc(stor.archive_gcs_bucket || "")}" />
          </div>
          <div class="field">
            <label>Azure Storage Account / Container</label>
            <div class="grid grid-2">
              <input id="stor-az-account" value="${esc(stor.archive_azure_account || "")}" />
              <input id="stor-az-container" value="${esc(stor.archive_azure_container || "")}" />
            </div>
          </div>
          <div class="field">
            <label>Object Prefix</label>
            <input id="stor-s3-prefix" value="${esc(stor.archive_s3_prefix || "")}" />
          </div>
        </div>
        <div class="space-between" style="margin-top:14px">
          <span class="small-text mono">${esc(db.path || "")}</span>
          <div class="row-flex">
            <button type="button" class="btn btn-secondary btn-sm" id="btn-stor-export">Export JSONL</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-stor-archive">Archive S3</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-stor-archive-gcs">Archive GCS</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-stor-archive-az">Archive Azure</button>
            <button type="button" class="btn btn-primary btn-sm" id="btn-stor-save">Link &amp; Save</button>
          </div>
        </div>
          </div>
        </details>
        <details class="connection-option">
          <summary>Cloud onboarding templates</summary>
          <div class="option-body">
            <label for="tpl-select">Deployment template</label>
          <select id="tpl-select" style="width:270px">
            <option value="single-account" ${STATE.templateTab === "single-account" ? "selected" : ""}>AWS — Single Account (Terraform)</option>
            <option value="organization" ${STATE.templateTab === "organization" ? "selected" : ""}>AWS — Organization (Terraform)</option>
            <option value="gcp-single" ${STATE.templateTab === "gcp-single" ? "selected" : ""}>GCP — Single Project (gcloud / SIEM SA)</option>
            <option value="gcp-organization" ${STATE.templateTab === "gcp-organization" ? "selected" : ""}>GCP — Whole Organization (Org Viewer)</option>
            <option value="azure-single" ${STATE.templateTab === "azure-single" ? "selected" : ""}>Azure — Single Subscription (az / Reader)</option>
            <option value="azure-organization" ${STATE.templateTab === "azure-organization" ? "selected" : ""}>Azure — Whole Entra Tenant / Mgmt Group</option>
          </select>
            <div id="template-files">${templateFiles()}</div>
          </div>
        </details>
      </div>
    </div>
  `;

  root.querySelectorAll("[data-conn-cloud]").forEach((btn) => {
    btn.onclick = () => {
      STATE.connCloud = btn.dataset.connCloud;
      renderConnections(root).then(() => {
        bindCombos(root);
        bindNavigationClicks(root);
      });
    };
  });

  document.getElementById("tpl-select").onchange = (e) => {
    STATE.templateTab = e.target.value;
    const files = document.getElementById("template-files");
    files.innerHTML = templateFiles();
    bindNavigationClicks(files);
  };
  root.querySelectorAll("[data-copy]").forEach((b) => {
    b.onclick = () => {
      navigator.clipboard.writeText(b.dataset.copy);
      toast("Copied");
    };
  });

  if (activeCloud === "aws") {
    document.getElementById("conn-mode").onchange = (e) => {
      STATE.connMode = e.target.value;
      renderConnections(root).then(() => {
        bindCombos(root);
        bindNavigationClicks(root);
      });
    };
    document.getElementById("conn-scope").onchange = (e) => {
      const ro = document.getElementById("conn-readonly");
      if (ro && e.target.value === "organization") ro.checked = true;
    };
    const btnConn = document.getElementById("btn-test-connect");
    btnConn.onclick = async () => {
      btnConn.disabled = true;
      try {
        const payload = {
          auth_mode: STATE.connMode,
          region: document.getElementById("conn-region").value.trim() || "eu-west-1",
          scope: document.getElementById("conn-scope").value,
          read_only_mode: document.getElementById("conn-readonly").checked,
        };
        if (STATE.connMode === "profile") {
          payload.profile_name = document.getElementById("conn-profile").value.trim();
        } else if (STATE.connMode === "assume_role") {
          payload.role_arn = document.getElementById("conn-role-arn").value.trim();
          payload.external_id = document.getElementById("conn-external-id").value.trim();
          payload.profile_name = document.getElementById("conn-profile").value.trim();
        } else if (STATE.connMode === "in_memory") {
          payload.access_key = document.getElementById("conn-ak").value.trim();
          payload.secret_key = document.getElementById("conn-sk").value.trim();
          payload.session_token = document.getElementById("conn-st").value.trim();
        }
        await api("/api/connect", { method: "POST", body: JSON.stringify(payload) });
        await refreshGlobalState();
        toast("AWS connected");
        await renderCurrentView();
      } catch (e) {
        toast(e.message, "err");
      } finally {
        btnConn.disabled = false;
      }
    };
    const btnDisc = document.getElementById("btn-disconnect");
    if (btnDisc) {
      btnDisc.onclick = async () => {
        await api("/api/connect/disconnect", { method: "POST" });
        await refreshGlobalState();
        toast("AWS disconnected");
        await renderCurrentView();
      };
    }
  } else if (activeCloud === "gcp") {
    document.getElementById("gcp-conn-mode").onchange = (e) => {
      STATE.gcpConnMode = e.target.value;
      renderConnections(root).then(() => {
        bindCombos(root);
        bindNavigationClicks(root);
      });
    };
    const btnGcp = document.getElementById("btn-gcp-connect");
    btnGcp.onclick = async () => {
      btnGcp.disabled = true;
      try {
        const payload = {
          auth_mode: STATE.gcpConnMode,
          scope: document.getElementById("gcp-scope").value,
          region: document.getElementById("gcp-region").value.trim() || "us-central1",
          project_id: document.getElementById("gcp-project-id").value.trim(),
          organization_id: document.getElementById("gcp-org-id").value.trim(),
          read_only_mode: document.getElementById("gcp-readonly").checked,
        };
        if (STATE.gcpConnMode === "gcloud_adc") {
          payload.gcloud_config = document.getElementById("gcp-gcloud-cfg").value.trim();
        } else if (STATE.gcpConnMode === "impersonate_sa") {
          payload.service_account = document.getElementById("gcp-sa-email").value.trim();
        } else if (STATE.gcpConnMode === "service_account_json") {
          payload.service_account_json = document.getElementById("gcp-sa-json").value.trim();
        } else if (STATE.gcpConnMode === "workload_identity") {
          payload.audience = document.getElementById("gcp-wif-aud").value.trim();
          payload.subject_token = document.getElementById("gcp-wif-tok").value.trim();
        } else {
          payload.access_token = document.getElementById("gcp-token").value.trim();
        }
        await api("/api/connect/gcp", { method: "POST", body: JSON.stringify(payload) });
        await refreshGlobalState();
        toast("GCP connected & verified");
        await renderCurrentView();
      } catch (e) {
        toast(e.message, "err");
      } finally {
        btnGcp.disabled = false;
      }
    };
    const btnGcpDisc = document.getElementById("btn-gcp-disconnect");
    if (btnGcpDisc) {
      btnGcpDisc.onclick = async () => {
        await api("/api/connect/gcp/disconnect", { method: "POST" });
        await refreshGlobalState();
        toast("GCP disconnected");
        await renderCurrentView();
      };
    }
  } else {
    document.getElementById("az-conn-mode").onchange = (e) => {
      STATE.azureConnMode = e.target.value;
      renderConnections(root).then(() => {
        bindCombos(root);
        bindNavigationClicks(root);
      });
    };
    const btnAz = document.getElementById("btn-az-connect");
    btnAz.onclick = async () => {
      btnAz.disabled = true;
      try {
        const payload = {
          auth_mode: STATE.azureConnMode,
          scope: document.getElementById("az-scope").value,
          location: document.getElementById("az-location").value.trim() || "eastus",
          subscription_id: document.getElementById("az-sub-id").value.trim(),
          management_group_id: document.getElementById("az-mg-id").value.trim(),
          read_only_mode: document.getElementById("az-readonly").checked,
        };
        if (STATE.azureConnMode === "service_principal") {
          payload.tenant_id = document.getElementById("az-tenant-id").value.trim();
          payload.client_id = document.getElementById("az-client-id").value.trim();
          payload.client_secret = document.getElementById("az-client-secret").value.trim();
        } else if (STATE.azureConnMode === "oidc_federated") {
          payload.tenant_id = document.getElementById("az-tenant-id").value.trim();
          payload.client_id = document.getElementById("az-client-id").value.trim();
          payload.federated_token = document.getElementById("az-fed-token").value.trim();
        } else if (STATE.azureConnMode === "managed_identity") {
          payload.client_id = document.getElementById("az-client-id").value.trim();
        } else if (STATE.azureConnMode === "in_memory_token") {
          payload.access_token = document.getElementById("az-token").value.trim();
          payload.graph_token = document.getElementById("az-graph-token").value.trim();
        }
        await api("/api/connect/azure", { method: "POST", body: JSON.stringify(payload) });
        await refreshGlobalState();
        toast("Azure connected & verified");
        await renderCurrentView();
      } catch (e) {
        toast(e.message, "err");
      } finally {
        btnAz.disabled = false;
      }
    };
    const btnAzDisc = document.getElementById("btn-az-disconnect");
    if (btnAzDisc) {
      btnAzDisc.onclick = async () => {
        await api("/api/connect/azure/disconnect", { method: "POST" });
        await refreshGlobalState();
        toast("Azure disconnected");
        await renderCurrentView();
      };
    }
  }

  document.getElementById("btn-stor-save").onclick = async () => {
    try {
      const res = await api("/api/storage", {
        method: "PUT",
        body: JSON.stringify({
          db_path: document.getElementById("stor-db-path").value.trim(),
          max_proxy_events: Number(document.getElementById("stor-max-px").value || 0),
          archive_s3_bucket: document.getElementById("stor-s3-bucket").value.trim(),
          archive_gcs_bucket: document.getElementById("stor-gcs-bucket").value.trim(),
          archive_azure_account: document.getElementById("stor-az-account").value.trim(),
          archive_azure_container: document.getElementById("stor-az-container").value.trim(),
          archive_s3_prefix: document.getElementById("stor-s3-prefix").value.trim() || "identity-shield-telemetry/",
        }),
      });
      await refreshGlobalState();
      toast(`Linked DB: ${res.db.path.split(/[\\/]/).pop()}`);
      await renderCurrentView();
    } catch (e) {
      toast(e.message, "err");
    }
  };
  document.getElementById("btn-stor-export").onclick = () => {
    window.location.href = withTokenQuery("/api/storage/export");
  };
  document.getElementById("btn-stor-archive").onclick = async () => {
    try {
      const res = await api("/api/storage/archive", {
        method: "POST",
        body: JSON.stringify({
          provider: "aws",
          bucket: document.getElementById("stor-s3-bucket").value.trim(),
          prefix: document.getElementById("stor-s3-prefix").value.trim(),
        }),
      });
      toast(`Archived ${res.records} records to ${res.s3_uri}`);
    } catch (e) {
      toast(e.message, "err");
    }
  };
  document.getElementById("btn-stor-archive-gcs").onclick = async () => {
    try {
      const res = await api("/api/storage/archive", {
        method: "POST",
        body: JSON.stringify({
          provider: "gcp",
          bucket: document.getElementById("stor-gcs-bucket").value.trim(),
          prefix: document.getElementById("stor-s3-prefix").value.trim(),
        }),
      });
      toast(`Archived ${res.records} records to ${res.uri}`);
    } catch (e) {
      toast(e.message, "err");
    }
  };
  document.getElementById("btn-stor-archive-az").onclick = async () => {
    try {
      const res = await api("/api/storage/archive", {
        method: "POST",
        body: JSON.stringify({
          provider: "azure",
          storage_account: document.getElementById("stor-az-account").value.trim(),
          container: document.getElementById("stor-az-container").value.trim(),
          prefix: document.getElementById("stor-s3-prefix").value.trim(),
        }),
      });
      toast(`Archived ${res.records} records to Azure Blob`);
    } catch (e) {
      toast(e.message, "err");
    }
  };
}

/* ------------------------------------------------------------------ */
/* 3. Lab Resources                                                   */
/* ------------------------------------------------------------------ */

async function renderLab(root) {
  const res = STATE.app.resources || {};
  const th = STATE.app.thresholds || {};
  const conns = STATE.app.connections || {};
  const connAws = conns.aws || STATE.app.connection || {};
  const connGcp = conns.gcp || {};
  const connAz = conns.azure || {};
  const labCloud = STATE.labCloud || "aws";
  const inv = STATE.probeData?.inventory || {};
  const probeCloud = STATE.probeData?.cloud_provider || "aws";
  const tfOut = STATE.probeData?.terraform_outputs || {};
  const doc = STATE.doctorData;

  const bucketOpts = Array.from(
    new Map(
      [
        ...(probeCloud === "aws" ? (inv.buckets || []) : []).map((b) => [b.name, { value: b.name, hint: b.lab_owned ? "Lab" : "Account" }]),
        ...(tfOut.data_bucket_name ? [[tfOut.data_bucket_name, { value: tfOut.data_bucket_name, hint: "Terraform" }]] : []),
        ["is-lab-crown-jewels", { value: "is-lab-crown-jewels", hint: "Default" }],
      ]
    ).values()
  );

  const keyOpts = [
    { value: "finance/q4.csv", hint: "Default" },
    { value: "sensitive/records.json", hint: "Sample" },
    { value: "secrets/config.json", hint: "Sample" },
  ];

  const trailOpts = Array.from(
    new Map(
      [
        ...(probeCloud === "aws" ? (inv.trails || []) : []).map((t) => [t.name, { value: t.name, hint: t.is_logging ? "Logging" : "Stopped" }]),
        ...(tfOut.trail_name ? [[tfOut.trail_name, { value: tfOut.trail_name, hint: "Terraform" }]] : []),
        ["identity-shield-trail", { value: "identity-shield-trail", hint: "Default" }],
      ]
    ).values()
  );

  const instanceOpts = (probeCloud === "aws" ? (inv.ec2_instances || []) : []).map((i) => ({
    value: i.instance_id,
    label: i.instance_id,
    hint: `${i.name} · ${i.state} · SSM:${i.ssm_status}`,
  }));
  if (tfOut.instance_id && !instanceOpts.some((x) => x.value === tfOut.instance_id)) {
    instanceOpts.unshift({ value: tfOut.instance_id, hint: "Terraform" });
  }

  const queueOpts = (probeCloud === "aws" ? (inv.queues || []) : []).map((q) => ({
    value: q.url,
    label: q.name,
    hint: `${q.messages_available ?? 0} msgs`,
  }));
  if (tfOut.queue_url && !queueOpts.some((x) => x.value === tfOut.queue_url)) {
    queueOpts.unshift({ value: tfOut.queue_url, label: "Terraform SQS Queue", hint: "Terraform" });
  }

  const userOpts = Array.from(
    new Map(
      [
        ...(probeCloud === "aws" ? (inv.iam_users || []) : []).map((u) => [u.name, { value: u.name, hint: u.lab_owned ? "Lab" : "IAM" }]),
        ["is-test-user", { value: "is-test-user", hint: "Default" }],
      ]
    ).values()
  );

  const roleOpts = Array.from(
    new Map(
      [
        ...(probeCloud === "aws" ? (inv.iam_roles || []) : []).map((r) => [r.name, { value: r.name, hint: "IAM Role" }]),
        ["is-admin-role", { value: "is-admin-role", hint: "Default" }],
      ]
    ).values()
  );

  // GCP dropdown options
  const gcpProjOpts = Array.from(
    new Map(
      [
        ...(((connGcp.identity || {}).project_id) ? [[connGcp.identity.project_id, { value: connGcp.identity.project_id, hint: "Active Session" }]] : []),
        ...(((connGcp.descriptor || {}).project_id) ? [[connGcp.descriptor.project_id, { value: connGcp.descriptor.project_id, hint: "Connection" }]] : []),
        ...(res.gcp_project_id ? [[res.gcp_project_id, { value: res.gcp_project_id, hint: "Saved" }]] : []),
      ]
    ).values()
  );
  const gcpBucketOpts = (probeCloud === "gcp" ? (inv.buckets || []) : []).map((b) => ({
    value: b.name,
    hint: b.project || "GCS",
  }));
  const gcpSecretOpts = (probeCloud === "gcp" ? (inv.secrets || []) : []).map((s) => ({
    value: s.name,
    hint: s.project || "Secret Manager",
  }));
  const gcpSaOpts = (probeCloud === "gcp" ? (inv.service_accounts || []) : []).map((sa) => ({
    value: sa.email,
    hint: sa.display_name || "Service Account",
  }));
  const gcpSinkOpts = Array.from(
    new Map(
      [
        ...(probeCloud === "gcp" ? (inv.log_sinks || []) : []).map((sk) => [sk.name, { value: sk.name, hint: sk.destination || "Cloud Logging" }]),
        ["identity-shield-audit-sink", { value: "identity-shield-audit-sink", hint: "Default" }],
      ]
    ).values()
  );

  // Azure dropdown options
  const azSubOpts = Array.from(
    new Map(
      [
        ...(probeCloud === "azure" ? (inv.subscriptions || []) : []).map((s) => [s.subscription_id, { value: s.subscription_id, hint: s.display_name || s.state || "Azure" }]),
        ...(((connAz.descriptor || {}).subscription_id) ? [[connAz.descriptor.subscription_id, { value: connAz.descriptor.subscription_id, hint: "Connection" }]] : []),
        ...(res.azure_subscription_id ? [[res.azure_subscription_id, { value: res.azure_subscription_id, hint: "Saved" }]] : []),
      ]
    ).values()
  );
  const azRgOpts = Array.from(
    new Map(
      [
        ...(probeCloud === "azure" ? (inv.resource_groups || []) : []).map((g) => [g.name, { value: g.name, hint: g.location || "RG" }]),
        ["rg-identity-shield-lab", { value: "rg-identity-shield-lab", hint: "Default" }],
      ]
    ).values()
  );
  const azVaultOpts = (probeCloud === "azure" ? (inv.key_vaults || []) : []).map((v) => ({
    value: v.name,
    hint: v.resource_group || v.location || "Key Vault",
  }));
  const azStorageOpts = (probeCloud === "azure" ? (inv.storage_accounts || []) : []).map((s) => ({
    value: s.name,
    hint: s.resource_group || s.location || "Storage",
  }));
  const azVmOpts = (probeCloud === "azure" ? (inv.vms || []) : []).map((v) => ({
    value: v.name,
    hint: v.resource_group || v.location || "VM",
  }));
  const azSpnOpts = (probeCloud === "azure" ? (inv.service_principals || []) : []).map((sp) => ({
    value: sp.app_id,
    hint: sp.display_name || "Entra App",
  }));

  const _blankDefault = (val, defaultVal) => {
    const v = String(val || "").trim();
    if (!v || v === defaultVal) return "";
    return v;
  };
  const awsPanelHtml = `
    <div class="lab-stack">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Target AWS Resources</h3>
            <div class="card-sub">Leave fields blank until selected from dropdowns or populated via Discover AWS.</div>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-secondary btn-sm" id="btn-run-probe">Discover AWS</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-run-doctor">Doctor (AWS)</button>
            <button type="button" class="btn btn-ghost btn-sm" id="btn-clear-aws-fields">Clear Fields</button>
          </div>
        </div>

        <div class="form-grid">
          <div class="grid grid-3">
            <div class="field">
              <label>Target S3 Bucket</label>
              ${comboHtml("res-bucket", _blankDefault(res.data_bucket, "is-lab-crown-jewels"), bucketOpts)}
            </div>
            <div class="field">
              <label>S3 Object Key</label>
              ${comboHtml("res-key", _blankDefault(res.data_key, "finance/q4.csv"), keyOpts)}
            </div>
            <div class="field">
              <label>CloudTrail Trail</label>
              ${comboHtml("res-trail", _blankDefault(res.trail_name, "identity-shield-trail"), trailOpts)}
            </div>
          </div>

          <div class="grid grid-4">
            <div class="field">
              <label>EC2 Instance ID</label>
              ${comboHtml("res-instance", res.instance_id || "", instanceOpts)}
            </div>
            <div class="field">
              <label>SQS Queue URL</label>
              ${comboHtml("res-queue", res.queue_url || "", queueOpts)}
            </div>
            <div class="field">
              <label>Test IAM User</label>
              ${comboHtml("res-user", _blankDefault(res.test_user_name, "is-test-user"), userOpts)}
            </div>
            <div class="field">
              <label>Test Admin Role</label>
              ${comboHtml("res-role", _blankDefault(res.admin_role_name, "is-admin-role"), roleOpts)}
            </div>
          </div>

          <div class="row-flex">
            <button type="button" class="btn btn-primary" id="btn-save-resources">Save AWS Targets</button>
          </div>
        </div>
      </div>

      <details class="lab-sandbox">
        <summary><span>Terraform sandbox</span><small>Optional AWS provisioning</small></summary>
        <div class="sandbox-body">
        <div class="space-between">
          <p class="section-note">Provision a disposable AWS environment for lab testing.</p>
          <span class="section-note">Budget $${th.budget_usd ?? 50}</span>
        </div>

        ${(connAws.connected && (connAws.descriptor || {}).read_only_mode)
      ? `<div class="notice warn" style="margin-bottom:10px">Read-Only SIEM Mode is active on this AWS connection: Deploy Lab and Destroy Lab are locked to protect your account.</div>`
      : ""
    }

        <div class="space-between" style="margin-bottom:12px">
          <div class="small-text">
            Data events: <strong>${th.enable_data_events ? "On" : "Off"}</strong> ·
            EC2 target: <strong>${th.enable_instance ? "On" : "Off"}</strong> ·
            <a href="#" data-goto="rules" style="color:var(--text);font-weight:600">Edit Thresholds</a>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-secondary" id="btn-tf-plan">Plan</button>
            <button type="button" class="btn btn-primary" id="btn-tf-up" ${(connAws.connected && (connAws.descriptor || {}).read_only_mode) ? "disabled title='Blocked in Read-Only SIEM Mode'" : ""}>Deploy Lab</button>
            <button type="button" class="btn btn-secondary" id="btn-tf-check">Check Residue</button>
            <button type="button" class="btn btn-danger" id="btn-tf-down" ${(connAws.connected && (connAws.descriptor || {}).read_only_mode) ? "disabled title='Blocked in Read-Only SIEM Mode'" : ""}>Destroy Lab</button>
          </div>
        </div>

        <div id="tf-output-area">
          ${STATE.activeJobId ? `<div class="terminal" id="lab-job-term">${STATE.jobLines.map(esc).join("\n")}</div>` : ``}
        </div>
      </div>
      </details>
    </div>
  `;

  const gcpPanelHtml = `
    <div class="lab-stack">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Target GCP Resources</h3>
            <div class="card-sub">Select existing buckets, secrets, service accounts, or log sinks from dropdowns or Discover GCP.</div>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-secondary btn-sm" id="btn-run-probe">Discover GCP</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-run-doctor">Doctor (GCP)</button>
            <button type="button" class="btn btn-ghost btn-sm" id="btn-clear-gcp-fields">Clear Fields</button>
          </div>
        </div>
        <div class="form-grid">
          <div class="grid grid-4">
            <div class="field">
              <label>GCP Project ID</label>
              ${comboHtml("res-gcp-project", res.gcp_project_id || "", gcpProjOpts)}
            </div>
            <div class="field">
              <label>GCP Region</label>
              ${comboHtml("res-gcp-region", res.gcp_region || "us-central1", GCP_REGIONS)}
            </div>
            <div class="field">
              <label>Target GCS Bucket</label>
              ${comboHtml("res-gcp-bucket", res.gcp_bucket || "", gcpBucketOpts)}
            </div>
            <div class="field">
              <label>GCS Object Key</label>
              ${comboHtml("res-gcp-key", _blankDefault(res.gcp_object_key, "finance/q4.csv"), ["id-shield-canary.txt", ...keyOpts])}
            </div>
          </div>
          <div class="grid grid-3">
            <div class="field">
              <label>Secret Manager Target</label>
              ${comboHtml("res-gcp-secret", res.gcp_secret_name || "", gcpSecretOpts)}
            </div>
            <div class="field">
              <label>Target Service Account</label>
              ${comboHtml("res-gcp-sa", res.gcp_service_account || "", gcpSaOpts)}
            </div>
            <div class="field">
              <label>Cloud Audit Log Sink</label>
              ${comboHtml("res-gcp-sink", _blankDefault(res.gcp_log_sink, "identity-shield-audit-sink"), gcpSinkOpts)}
            </div>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-primary" id="btn-save-gcp-resources">Save GCP Targets</button>
            <button type="button" class="btn btn-secondary" id="btn-gcp-seed">Seed Canary Object</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">GCP Audit &amp; Lab Telemetry</h3>
          <span class="badge ${connGcp.connected ? "ok" : "warn"}">${connGcp.connected ? "GCP Online" : "GCP Offline"}</span>
        </div>
        <div class="form-grid">
          <div class="notice ${connGcp.connected ? "ok" : "warn"}">
            ${connGcp.connected
      ? `Connected as <strong>${esc((connGcp.identity || {}).principal || "GCP session")}</strong> (${esc((connGcp.descriptor || {}).scope || "single_project")} · ${(connGcp.descriptor || {}).read_only_mode ? "Read-Only SIEM" : "Sandbox Live Ready"}). Discover assets, seed a harmless canary file, and run a Live Smoke Test or Live GCP Variant Campaign.`
      : `Connect GCP in <a href="#" data-goto="connections" data-conn-cloud="gcp" style="color:inherit;font-weight:600">Connections -&gt; Google Cloud (GCP)</a> using gcloud ADC, Service Account Impersonation, SA JSON, Workload Identity, or Access Token.`
    }
          </div>
          <div class="field">
            <label>Enable Data Access Audit Logs &amp; Read-Only Viewer</label>
            <pre class="terminal" style="margin:0">gcloud projects add-iam-policy-binding ${esc(res.gcp_project_id || "<PROJECT_ID>")} --member=serviceAccount:identity-shield-siem@${esc(res.gcp_project_id || "<PROJECT_ID>")}.iam.gserviceaccount.com --role=roles/logging.viewer
gcloud logging sinks list --project=${esc(res.gcp_project_id || "<PROJECT_ID>")}</pre>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-primary btn-sm" id="btn-gcp-smoke">Run GCP Live Smoke Test</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-pull-gcp-lab">Pull GCP Audit Logs</button>
            <button type="button" class="btn btn-secondary btn-sm" data-goto="connections" data-conn-cloud="gcp">Manage GCP Connection</button>
          </div>
          <div id="gcp-smoke-out" class="hidden"></div>
        </div>
      </div>
    </div>
  `;

  const azurePanelHtml = `
    <div class="lab-stack">
      <div class="card">
        <div class="card-header">
          <div>
            <h3 class="card-title">Target Azure &amp; Entra Resources</h3>
            <div class="card-sub">Select existing subscriptions, Key Vaults, storage accounts, VMs, or apps from dropdowns or Discover Azure.</div>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-secondary btn-sm" id="btn-run-probe">Discover Azure</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-run-doctor">Doctor (Azure)</button>
            <button type="button" class="btn btn-ghost btn-sm" id="btn-clear-az-fields">Clear Fields</button>
          </div>
        </div>
        <div class="form-grid">
          <div class="grid grid-4">
            <div class="field">
              <label>Azure Subscription ID</label>
              ${comboHtml("res-az-sub", res.azure_subscription_id || "", azSubOpts)}
            </div>
            <div class="field">
              <label>Azure Location</label>
              ${comboHtml("res-az-loc", res.azure_location || "eastus", AZURE_LOCATIONS)}
            </div>
            <div class="field">
              <label>Resource Group</label>
              ${comboHtml("res-az-rg", _blankDefault(res.azure_resource_group, "rg-identity-shield-lab"), azRgOpts)}
            </div>
            <div class="field">
              <label>Key Vault Name</label>
              ${comboHtml("res-az-vault", res.azure_key_vault || "", azVaultOpts)}
            </div>
          </div>
          <div class="grid grid-4">
            <div class="field">
              <label>Key Vault Secret Name</label>
              ${comboHtml("res-az-secret", _blankDefault(res.azure_secret_name, "lab-secret"), ["lab-secret", "api-token", "db-password"])}
            </div>
            <div class="field">
              <label>Storage Account</label>
              ${comboHtml("res-az-storage", res.azure_storage_account || "", azStorageOpts)}
            </div>
            <div class="field">
              <label>Target Compute VM</label>
              ${comboHtml("res-az-vm", res.azure_vm_name || "", azVmOpts)}
            </div>
            <div class="field">
              <label>Entra Service Principal (App ID)</label>
              ${comboHtml("res-az-spn", res.azure_spn_id || "", azSpnOpts)}
            </div>
          </div>
          <div>
            <button type="button" class="btn btn-primary" id="btn-save-azure-resources">Save Azure Targets</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Azure Activity &amp; Entra Telemetry</h3>
          <span class="badge ${connAz.connected ? "ok" : "warn"}">${connAz.connected ? "Azure Online" : "Azure Offline"}</span>
        </div>
        <div class="form-grid">
          <div class="notice ${connAz.connected ? "ok" : "warn"}">
            ${connAz.connected
      ? `Connected as <strong>${esc((connAz.identity || {}).principal || "Azure session")}</strong> (${esc((connAz.descriptor || {}).scope || "single_subscription")}). Click <strong>Discover Azure</strong> to inspect subscriptions, resource groups, Key Vaults, storage accounts &amp; VMs.`
      : `Connect Azure in <a href="#" data-goto="connections" style="color:inherit;font-weight:600">Connections -&gt; Microsoft Azure</a> using az CLI, App Registration Secret, OIDC Federated, Managed Identity, or Token.`
    }
          </div>
          <div class="field">
            <label>Read-Only Security Reader Role &amp; Activity Check</label>
            <pre class="terminal" style="margin:0">az role assignment create --assignee &lt;APP_ID&gt; --role "Security Reader" --scope /subscriptions/${esc(res.azure_subscription_id || "<SUB_ID>")}
az monitor activity-log list --max-events 25</pre>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-primary btn-sm" id="btn-pull-az-lab">Pull Azure &amp; Entra Logs</button>
            <button type="button" class="btn btn-secondary btn-sm" data-goto="connections">Manage Azure Connection</button>
          </div>
        </div>
      </div>
    </div>
  `;

  root.innerHTML = `
    <div class="lab-toolbar">
      <div class="space-between" style="flex-wrap:wrap;gap:10px">
        <div class="subtabs" style="margin-bottom:0;border:none">
          <button type="button" class="subtab ${labCloud === "aws" ? "active" : ""}" data-lcloud="aws">
            AWS <span class="badge ${connAws.connected ? "ok" : "warn"}" style="margin-left:6px">${connAws.connected ? "Online" : "Offline"}</span>
          </button>
          <button type="button" class="subtab ${labCloud === "gcp" ? "active" : ""}" data-lcloud="gcp">
            GCP <span class="badge ${connGcp.connected ? "ok" : "warn"}" style="margin-left:6px">${connGcp.connected ? "Online" : "Offline"}</span>
          </button>
          <button type="button" class="subtab ${labCloud === "azure" ? "active" : ""}" data-lcloud="azure">
            Azure <span class="badge ${connAz.connected ? "ok" : "warn"}" style="margin-left:6px">${connAz.connected ? "Online" : "Offline"}</span>
          </button>
        </div>
        <div class="row-flex">
          <button type="button" class="btn btn-secondary btn-sm" id="btn-run-mc-census">Asset census</button>
          <button type="button" class="btn btn-secondary btn-sm" id="btn-run-doctor-all">Check all clouds</button>
        </div>
      </div>
    </div>

    ${labCloud === "aws" ? awsPanelHtml : labCloud === "gcp" ? gcpPanelHtml : azurePanelHtml}

    ${STATE.mcCensusData
      ? `
      <div class="card section-gap">
        <div class="card-header">
          <h3 class="card-title">Connected Multi-Cloud Asset Census</h3>
          <span class="badge ${STATE.mcCensusData.connected ? "ok" : "warn"}">${STATE.mcCensusData.connected ? Object.keys(STATE.mcCensusData.clouds || {}).join(", ").toUpperCase() : "Not Connected"}</span>
        </div>
        ${STATE.mcCensusData.error ? `<div class="notice warn">${esc(STATE.mcCensusData.error)}</div>` : `<pre class="terminal" style="max-height:260px">${esc(JSON.stringify(STATE.mcCensusData.clouds || {}, null, 2))}</pre>`}
      </div>
    `
      : ""
    }

    ${doc
      ? `
      <div class="card section-gap">
        <div class="card-header">
          <h3 class="card-title">Doctor Checks (${esc(String(doc.cloud_provider || labCloud).toUpperCase())})</h3>
          <span class="badge ${doc.ok ? "ok" : "err"}">${doc.ok ? "OK" : "Issues"}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Check</th><th>Status</th><th>Detail</th><th>Fix</th></tr></thead>
            <tbody>${(doc.checks || [])
        .map(
          (c) => `<tr><td class="mono">${esc(c.name)}</td><td><span class="badge ${c.status === "ok" ? "ok" : c.status === "warn" ? "warn" : "err"}">${esc(c.status)}</span></td><td>${esc(c.detail)}</td><td class="small-text">${esc(c.remedy || "")}</td></tr>`
        )
        .join("")}</tbody>
          </table>
        </div>
      </div>
    `
      : ""
    }

    ${STATE.probeData && probeCloud === labCloud
      ? STATE.probeData.error
        ? `<div class="notice err section-gap">${esc(STATE.probeData.error)}</div>`
        : probeCloud === "aws"
          ? `
      <div class="card section-gap">
        <div class="card-header">
          <h3 class="card-title">Discovered AWS Inventory (${esc(STATE.probeData.region)})</h3>
          <div style="width:200px">
            <select id="probe-kind">
              <option value="buckets" ${STATE.probeTab === "buckets" ? "selected" : ""}>S3 Buckets (${(inv.buckets || []).length})</option>
              <option value="trails" ${STATE.probeTab === "trails" ? "selected" : ""}>CloudTrail Trails (${(inv.trails || []).length})</option>
              <option value="ec2" ${STATE.probeTab === "ec2" ? "selected" : ""}>EC2 Instances (${(inv.ec2_instances || []).length})</option>
              <option value="queues" ${STATE.probeTab === "queues" ? "selected" : ""}>SQS Queues (${(inv.queues || []).length})</option>
            </select>
          </div>
        </div>
        <div class="table-wrap" style="max-height:280px;overflow:auto">
          <table>
            ${STATE.probeTab === "buckets"
              ? `<thead><tr><th>Bucket</th><th>Scope</th><th></th></tr></thead><tbody>${(inv.buckets || []).map((b) => `<tr><td class="mono">${esc(b.name)}</td><td><span class="badge">${b.lab_owned ? "Lab" : "Account"}</span></td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="data_bucket" data-bind-val="${esc(b.name)}">Use</button></td></tr>`).join("") || `<tr><td colspan="3" class="muted-text">None found.</td></tr>`}</tbody>`
              : STATE.probeTab === "trails"
                ? `<thead><tr><th>Trail</th><th>Status</th><th>Data Events</th><th>S3 Bucket</th><th></th></tr></thead><tbody>${(inv.trails || []).map((t) => `<tr><td class="mono">${esc(t.name)}</td><td><span class="badge ${t.is_logging ? "ok" : "err"}">${t.is_logging ? "Logging" : "Stopped"}</span></td><td><span class="badge ${t.s3_data_events ? "ok" : "warn"}">${t.s3_data_events ? "On" : "Off"}</span></td><td class="mono small-text">${esc(t.s3_bucket || "-")}</td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="trail_name" data-bind-val="${esc(t.name)}">Use</button></td></tr>`).join("") || `<tr><td colspan="5" class="muted-text">None found.</td></tr>`}</tbody>`
                : STATE.probeTab === "ec2"
                  ? `<thead><tr><th>Instance ID</th><th>Name</th><th>State</th><th>SSM</th><th></th></tr></thead><tbody>${(inv.ec2_instances || []).map((i) => `<tr><td class="mono">${esc(i.instance_id)}</td><td>${esc(i.name)}</td><td><span class="badge ${i.state === "running" ? "ok" : "warn"}">${esc(i.state)}</span></td><td class="mono">${esc(i.ssm_status)}</td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="instance_id" data-bind-val="${esc(i.instance_id)}">Use</button></td></tr>`).join("") || `<tr><td colspan="5" class="muted-text">None found.</td></tr>`}</tbody>`
                  : `<thead><tr><th>Queue</th><th>Messages</th><th></th></tr></thead><tbody>${(inv.queues || []).map((q) => `<tr><td class="mono">${esc(q.name)}</td><td class="mono">${q.messages_available ?? "-"}</td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="queue_url" data-bind-val="${esc(q.url)}">Use</button></td></tr>`).join("") || `<tr><td colspan="3" class="muted-text">None found.</td></tr>`}</tbody>`
            }
          </table>
        </div>
      </div>
    `
          : probeCloud === "gcp"
            ? `
      <div class="card section-gap">
        <div class="card-header">
          <h3 class="card-title">Discovered GCP Inventory (${esc(STATE.probeData.project_id || "GCP")})</h3>
          <div style="width:220px">
            <select id="probe-kind">
              <option value="gcp_buckets" ${STATE.probeTab === "gcp_buckets" ? "selected" : ""}>GCS Buckets (${(inv.buckets || []).length})</option>
              <option value="gcp_sas" ${STATE.probeTab === "gcp_sas" ? "selected" : ""}>Service Accounts (${(inv.service_accounts || []).length})</option>
              <option value="gcp_secrets" ${STATE.probeTab === "gcp_secrets" ? "selected" : ""}>Secret Manager (${(inv.secrets || []).length})</option>
              <option value="gcp_sinks" ${STATE.probeTab === "gcp_sinks" ? "selected" : ""}>Log Sinks (${(inv.log_sinks || []).length})</option>
            </select>
          </div>
        </div>
        <div class="table-wrap" style="max-height:280px;overflow:auto">
          <table>
            ${STATE.probeTab === "gcp_sas"
              ? `<thead><tr><th>Service Account</th><th>Display Name</th><th>Project</th><th></th></tr></thead><tbody>${(inv.service_accounts || []).map((sa) => `<tr><td class="mono">${esc(sa.email)}</td><td>${esc(sa.display_name || "-")}</td><td class="mono">${esc(sa.project)}</td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="gcp_service_account" data-bind-val="${esc(sa.email)}">Use</button></td></tr>`).join("") || `<tr><td colspan="4" class="muted-text">None found.</td></tr>`}</tbody>`
              : STATE.probeTab === "gcp_secrets"
                ? `<thead><tr><th>Secret</th><th>Resource Name</th><th>Project</th><th></th></tr></thead><tbody>${(inv.secrets || []).map((s) => `<tr><td class="mono">${esc(s.name)}</td><td class="mono small-text">${esc(s.full_name)}</td><td class="mono">${esc(s.project)}</td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="gcp_secret_name" data-bind-val="${esc(s.name)}">Use</button></td></tr>`).join("") || `<tr><td colspan="4" class="muted-text">None found.</td></tr>`}</tbody>`
                : STATE.probeTab === "gcp_sinks"
                  ? `<thead><tr><th>Sink Name</th><th>Destination</th><th>Project</th><th></th></tr></thead><tbody>${(inv.log_sinks || []).map((sk) => `<tr><td class="mono">${esc(sk.name)}</td><td class="mono small-text">${esc(sk.destination || "-")}</td><td class="mono">${esc(sk.project)}</td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="gcp_log_sink" data-bind-val="${esc(sk.name)}">Use</button></td></tr>`).join("") || `<tr><td colspan="4" class="muted-text">None found.</td></tr>`}</tbody>`
                  : `<thead><tr><th>GCS Bucket</th><th>Project</th><th>Scope</th><th></th></tr></thead><tbody>${(inv.buckets || []).map((b) => `<tr><td class="mono">${esc(b.name)}</td><td class="mono">${esc(b.project)}</td><td><span class="badge">${esc(b.scope || "project")}</span></td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="gcp_bucket" data-bind-val="${esc(b.name)}">Use</button></td></tr>`).join("") || `<tr><td colspan="4" class="muted-text">None found.</td></tr>`}</tbody>`
            }
          </table>
        </div>
      </div>
    `
            : `
      <div class="card section-gap">
        <div class="card-header">
          <h3 class="card-title">Discovered Azure &amp; Entra Inventory</h3>
          <div style="width:230px">
            <select id="probe-kind">
              <option value="az_kv" ${STATE.probeTab === "az_kv" ? "selected" : ""}>Key Vaults (${(inv.key_vaults || []).length})</option>
              <option value="az_storage" ${STATE.probeTab === "az_storage" ? "selected" : ""}>Storage Accounts (${(inv.storage_accounts || []).length})</option>
              <option value="az_rg" ${STATE.probeTab === "az_rg" ? "selected" : ""}>Resource Groups (${(inv.resource_groups || []).length})</option>
              <option value="az_vms" ${STATE.probeTab === "az_vms" ? "selected" : ""}>Compute VMs (${(inv.vms || []).length})</option>
              <option value="az_subs" ${STATE.probeTab === "az_subs" ? "selected" : ""}>Subscriptions (${(inv.subscriptions || []).length})</option>
              <option value="az_spns" ${STATE.probeTab === "az_spns" ? "selected" : ""}>Entra Service Principals (${(inv.service_principals || []).length})</option>
            </select>
          </div>
        </div>
        <div class="table-wrap" style="max-height:280px;overflow:auto">
          <table>
            ${STATE.probeTab === "az_storage"
              ? `<thead><tr><th>Storage Account</th><th>Resource Group</th><th>Location</th><th></th></tr></thead><tbody>${(inv.storage_accounts || []).map((s) => `<tr><td class="mono">${esc(s.name)}</td><td class="mono">${esc(s.resource_group || "-")}</td><td class="mono">${esc(s.location || "-")}</td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="azure_storage_account" data-bind-val="${esc(s.name)}">Use</button></td></tr>`).join("") || `<tr><td colspan="4" class="muted-text">None found.</td></tr>`}</tbody>`
              : STATE.probeTab === "az_rg"
                ? `<thead><tr><th>Resource Group</th><th>Location</th><th></th></tr></thead><tbody>${(inv.resource_groups || []).map((g) => `<tr><td class="mono">${esc(g.name)}</td><td class="mono">${esc(g.location || "-")}</td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="azure_resource_group" data-bind-val="${esc(g.name)}">Use</button></td></tr>`).join("") || `<tr><td colspan="3" class="muted-text">None found.</td></tr>`}</tbody>`
                : STATE.probeTab === "az_vms"
                  ? `<thead><tr><th>VM Name</th><th>Resource Group</th><th>Location</th><th></th></tr></thead><tbody>${(inv.vms || []).map((v) => `<tr><td class="mono">${esc(v.name)}</td><td class="mono">${esc(v.resource_group || "-")}</td><td class="mono">${esc(v.location || "-")}</td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="azure_vm_name" data-bind-val="${esc(v.name)}">Use</button></td></tr>`).join("") || `<tr><td colspan="4" class="muted-text">None found.</td></tr>`}</tbody>`
                  : STATE.probeTab === "az_subs"
                    ? `<thead><tr><th>Subscription ID</th><th>Name</th><th>State</th><th></th></tr></thead><tbody>${(inv.subscriptions || []).map((s) => `<tr><td class="mono">${esc(s.subscription_id)}</td><td>${esc(s.display_name || "-")}</td><td><span class="badge">${esc(s.state || "-")}</span></td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="azure_subscription_id" data-bind-val="${esc(s.subscription_id)}">Use</button></td></tr>`).join("") || `<tr><td colspan="4" class="muted-text">None found.</td></tr>`}</tbody>`
                    : STATE.probeTab === "az_spns"
                      ? `<thead><tr><th>App / Client ID</th><th>Display Name</th><th></th></tr></thead><tbody>${(inv.service_principals || []).map((sp) => `<tr><td class="mono">${esc(sp.app_id)}</td><td>${esc(sp.display_name || "-")}</td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="azure_spn_id" data-bind-val="${esc(sp.app_id)}">Use</button></td></tr>`).join("") || `<tr><td colspan="3" class="muted-text">None found.</td></tr>`}</tbody>`
                      : `<thead><tr><th>Key Vault</th><th>Resource Group</th><th>Location</th><th></th></tr></thead><tbody>${(inv.key_vaults || []).map((k) => `<tr><td class="mono">${esc(k.name)}</td><td class="mono">${esc(k.resource_group || "-")}</td><td class="mono">${esc(k.location || "-")}</td><td><button type="button" class="btn btn-secondary btn-sm" data-bind-field="azure_key_vault" data-bind-val="${esc(k.name)}">Use</button></td></tr>`).join("") || `<tr><td colspan="4" class="muted-text">None found.</td></tr>`}</tbody>`
            }
          </table>
        </div>
      </div>
    `
      : ""
    }
  `;

  root.querySelectorAll("[data-lcloud]").forEach((btn) => {
    btn.onclick = () => {
      STATE.labCloud = btn.dataset.lcloud;
      if (STATE.labCloud === "aws") STATE.probeTab = "buckets";
      else if (STATE.labCloud === "gcp") STATE.probeTab = "gcp_buckets";
      else STATE.probeTab = "az_kv";
      renderCurrentView();
    };
  });

  const probeSelect = document.getElementById("probe-kind");
  if (probeSelect) {
    probeSelect.onchange = (e) => {
      STATE.probeTab = e.target.value;
      renderCurrentView();
    };
  }
  root.querySelectorAll("[data-bind-field]").forEach((btn) => {
    btn.onclick = async () => {
      await api("/api/lab/resources", {
        method: "POST",
        body: JSON.stringify({ [btn.dataset.bindField]: btn.dataset.bindVal }),
      });
      await refreshGlobalState();
      toast(`Bound ${btn.dataset.bindField}`);
      await renderCurrentView();
    };
  });

  const clrAwsBtn = document.getElementById("btn-clear-aws-fields");
  if (clrAwsBtn) {
    clrAwsBtn.onclick = () => {
      ["res-bucket", "res-key", "res-trail", "res-instance", "res-queue", "res-user", "res-role"].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.value = "";
      });
    };
  }
  const clrGcpBtn = document.getElementById("btn-clear-gcp-fields");
  if (clrGcpBtn) {
    clrGcpBtn.onclick = () => {
      ["res-gcp-project", "res-gcp-bucket", "res-gcp-key", "res-gcp-secret", "res-gcp-sa", "res-gcp-sink"].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.value = "";
      });
    };
  }
  const clrAzBtn = document.getElementById("btn-clear-az-fields");
  if (clrAzBtn) {
    clrAzBtn.onclick = () => {
      ["res-az-sub", "res-az-rg", "res-az-vault", "res-az-secret", "res-az-storage", "res-az-vm", "res-az-spn"].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.value = "";
      });
    };
  }

  const saveAwsBtn = document.getElementById("btn-save-resources");
  if (saveAwsBtn) {
    saveAwsBtn.onclick = async () => {
      await api("/api/lab/resources", {
        method: "POST",
        body: JSON.stringify({
          data_bucket: document.getElementById("res-bucket").value.trim(),
          data_key: document.getElementById("res-key").value.trim(),
          trail_name: document.getElementById("res-trail").value.trim(),
          instance_id: document.getElementById("res-instance").value.trim(),
          queue_url: document.getElementById("res-queue").value.trim(),
          test_user_name: document.getElementById("res-user").value.trim(),
          admin_role_name: document.getElementById("res-role").value.trim(),
        }),
      });
      await refreshGlobalState();
      toast("AWS targets saved");
    };
  }

  const saveGcpBtn = document.getElementById("btn-save-gcp-resources");
  if (saveGcpBtn) {
    saveGcpBtn.onclick = async () => {
      await api("/api/lab/resources", {
        method: "POST",
        body: JSON.stringify({
          gcp_project_id: document.getElementById("res-gcp-project").value.trim(),
          gcp_region: document.getElementById("res-gcp-region").value.trim(),
          gcp_bucket: document.getElementById("res-gcp-bucket").value.trim(),
          gcp_object_key: document.getElementById("res-gcp-key").value.trim(),
          gcp_secret_name: document.getElementById("res-gcp-secret").value.trim(),
          gcp_service_account: document.getElementById("res-gcp-sa").value.trim(),
          gcp_log_sink: document.getElementById("res-gcp-sink").value.trim(),
        }),
      });
      await refreshGlobalState();
      toast("GCP targets saved");
    };
  }

  const saveAzBtn = document.getElementById("btn-save-azure-resources");
  if (saveAzBtn) {
    saveAzBtn.onclick = async () => {
      await api("/api/lab/resources", {
        method: "POST",
        body: JSON.stringify({
          azure_subscription_id: document.getElementById("res-az-sub").value.trim(),
          azure_location: document.getElementById("res-az-loc").value.trim(),
          azure_resource_group: document.getElementById("res-az-rg").value.trim(),
          azure_key_vault: document.getElementById("res-az-vault").value.trim(),
          azure_secret_name: document.getElementById("res-az-secret").value.trim(),
          azure_storage_account: document.getElementById("res-az-storage").value.trim(),
          azure_vm_name: document.getElementById("res-az-vm").value.trim(),
          azure_spn_id: document.getElementById("res-az-spn").value.trim(),
        }),
      });
      await refreshGlobalState();
      toast("Azure targets saved");
    };
  }

  const runProbeBtn = document.getElementById("btn-run-probe");
  if (runProbeBtn) {
    runProbeBtn.onclick = async (e) => {
      e.target.disabled = true;
      try {
        STATE.probeData = await api("/api/lab/census", {
          method: "POST",
          body: JSON.stringify({ cloud_provider: labCloud }),
        });
        toast(STATE.probeData.error ? STATE.probeData.error : `${labCloud.toUpperCase()} resources discovered`, STATE.probeData.error ? "err" : "ok");
        await renderCurrentView();
      } catch (err) {
        toast(err.message, "err");
      } finally {
        e.target.disabled = false;
      }
    };
  }

  const pullGcpLab = document.getElementById("btn-pull-gcp-lab");
  if (pullGcpLab) {
    pullGcpLab.onclick = async (e) => {
      e.target.disabled = true;
      try {
        const out = await api("/api/clouds/pull", { method: "POST", body: JSON.stringify({ cloud_provider: "gcp", hours: 24, replay_rules: true }) });
        await refreshGlobalState();
        toast(`Pulled ${out.total_ingested} GCP Audit Log events`);
      } catch (err) {
        toast(err.message, "err");
      } finally {
        e.target.disabled = false;
      }
    };
  }

  const gcpSeedBtn = document.getElementById("btn-gcp-seed");
  if (gcpSeedBtn) {
    gcpSeedBtn.onclick = async (e) => {
      e.target.disabled = true;
      try {
        const bucket = document.getElementById("res-gcp-bucket").value.trim();
        const objName = document.getElementById("res-gcp-key").value.trim() || "id-shield-canary.txt";
        const resSeed = await api("/api/lab/seed", {
          method: "POST",
          body: JSON.stringify({ cloud_provider: "gcp", bucket, object_name: objName }),
        });
        await refreshGlobalState();
        toast(`Seeded benign canary ${resSeed.uri}`);
        await renderCurrentView();
      } catch (err) {
        toast(err.message, "err");
      } finally {
        e.target.disabled = false;
      }
    };
  }

  const gcpSmokeBtn = document.getElementById("btn-gcp-smoke");
  if (gcpSmokeBtn) {
    gcpSmokeBtn.onclick = async (e) => {
      e.target.disabled = true;
      const box = document.getElementById("gcp-smoke-out");
      if (box) {
        box.classList.remove("hidden");
        box.innerHTML = `<div class="notice info">Running safe live GCP read probes, waiting for Cloud Audit Logs, and evaluating rules...</div>`;
      }
      try {
        const resSmoke = await api("/api/lab/smoke-test", {
          method: "POST",
          body: JSON.stringify({ cloud_provider: "gcp" }),
        });
        await refreshGlobalState();
        if (box) {
          box.innerHTML = `<pre class="terminal">${esc(JSON.stringify(resSmoke, null, 2))}</pre>`;
        }
        toast(`Smoke test done: pulled ${resSmoke.logs_pulled} GCP audit event(s)`);
      } catch (err) {
        if (box) box.innerHTML = `<div class="notice err">${esc(err.message)}</div>`;
        toast(err.message, "err");
      } finally {
        e.target.disabled = false;
      }
    };
  }

  const pullAzLab = document.getElementById("btn-pull-az-lab");
  if (pullAzLab) {
    pullAzLab.onclick = async (e) => {
      e.target.disabled = true;
      try {
        const out = await api("/api/clouds/pull", { method: "POST", body: JSON.stringify({ cloud_provider: "azure", hours: 24, replay_rules: true }) });
        await refreshGlobalState();
        toast(`Pulled ${out.total_ingested} Azure / Entra events`);
      } catch (err) {
        toast(err.message, "err");
      } finally {
        e.target.disabled = false;
      }
    };
  }

  document.getElementById("btn-run-mc-census").onclick = async (e) => {
    e.target.disabled = true;
    try {
      STATE.mcCensusData = await api("/api/clouds/census", { method: "POST", body: JSON.stringify({ cloud_provider: "connected" }) });
      toast(STATE.mcCensusData.error ? STATE.mcCensusData.error : "Multi-cloud asset census updated", STATE.mcCensusData.error ? "warn" : "ok");
      await renderCurrentView();
    } catch (err) {
      toast(err.message, "err");
    } finally {
      e.target.disabled = false;
    }
  };

  const docSingle = document.getElementById("btn-run-doctor");
  if (docSingle) {
    docSingle.onclick = async (e) => {
      e.target.disabled = true;
      try {
        STATE.doctorData = await api("/api/lab/doctor", {
          method: "POST",
          body: JSON.stringify({ cloud_provider: labCloud }),
        });
        await renderCurrentView();
      } catch (err) {
        toast(err.message, "err");
      } finally {
        e.target.disabled = false;
      }
    };
  }

  document.getElementById("btn-run-doctor-all").onclick = async (e) => {
    e.target.disabled = true;
    try {
      STATE.doctorData = await api("/api/lab/doctor", {
        method: "POST",
        body: JSON.stringify({ cloud_provider: "all" }),
      });
      await renderCurrentView();
    } catch (err) {
      toast(err.message, "err");
    } finally {
      e.target.disabled = false;
    }
  };

  const tfPlan = document.getElementById("btn-tf-plan");
  if (tfPlan) {
    tfPlan.onclick = async (e) => {
      e.target.disabled = true;
      const area = document.getElementById("tf-output-area");
      area.innerHTML = `<div class="terminal">Running terraform plan...</div>`;
      try {
        const resPlan = await api("/api/lab/plan", { method: "POST", body: JSON.stringify({}) });
        area.innerHTML = `<div class="terminal">${esc(resPlan.output || resPlan.error || "Done")}</div>`;
        toast(resPlan.ok ? "Plan succeeded" : "Plan failed", resPlan.ok ? "ok" : "err");
      } catch (err) {
        area.innerHTML = `<div class="notice err">${esc(err.message)}</div>`;
      } finally {
        e.target.disabled = false;
      }
    };
  }

  const tfUp = document.getElementById("btn-tf-up");
  if (tfUp) {
    tfUp.onclick = async () => {
      if (!confirm("Deploy AWS lab resources with Terraform?")) return;
      const resUp = await api("/api/lab/up", { method: "POST", body: JSON.stringify({}) });
      attachJobStream(resUp.job_id, "lab-job-term", () => {
        document.getElementById("tf-output-area").innerHTML = `<div class="terminal" id="lab-job-term"></div>`;
      });
    };
  }

  const tfDown = document.getElementById("btn-tf-down");
  if (tfDown) {
    tfDown.onclick = async () => {
      if (!confirm("Destroy AWS lab resources and check for residue?")) return;
      const resDown = await api("/api/lab/down", { method: "POST", body: JSON.stringify({ check_only: false }) });
      attachJobStream(resDown.job_id, "lab-job-term", () => {
        document.getElementById("tf-output-area").innerHTML = `<div class="terminal" id="lab-job-term"></div>`;
      });
    };
  }

  const tfCheck = document.getElementById("btn-tf-check");
  if (tfCheck) {
    tfCheck.onclick = async () => {
      const resCheck = await api("/api/lab/down", { method: "POST", body: JSON.stringify({ check_only: true }) });
      attachJobStream(resCheck.job_id, "lab-job-term", () => {
        document.getElementById("tf-output-area").innerHTML = `<div class="terminal" id="lab-job-term"></div>`;
      });
    };
  }
}

/* ------------------------------------------------------------------ */
/* 4. Attacks                                                         */
/* ------------------------------------------------------------------ */

async function renderAttacks(root) {
  const qs = STATE.attackCloud && STATE.attackCloud !== "all" ? `?cloud_provider=${encodeURIComponent(STATE.attackCloud)}` : "";
  STATE.attacksData = await api(`/api/attacks${qs}`);
  const attacks = STATE.attacksData.attacks || [];

  const rows = attacks
    .map(
      (a) => {
        const cp = (a.cloud_provider || "aws").toUpperCase();
        const isCat = a.catalogue_backed !== false;
        return `
      <tr>
        <td class="mono"><span class="badge">${esc(cp)}</span> <strong>${esc(a.technique_id)}</strong>${a.custom ? ` <span class="badge info">Custom</span>` : ""}</td>
        <td>${esc(a.name)}</td>
        <td class="mono">${esc(a.tactic)}</td>
        <td class="mono small-text">${esc((a.event_names || []).join(", "))}</td>
        <td><span class="badge ${a.enabled ? "ok" : "warn"}">${a.enabled ? "Enabled" : "Disabled"}</span></td>
        <td><span class="badge ${a.live_capability.available ? "ok" : "warn"}" title="${esc(a.live_capability.reason || "")}">${a.live_capability.available ? "Live Ready" : (cp === "AWS" ? "Gated" : "Offline (Synth OK)")}</span></td>
        <td class="mono">${a.variant_count}</td>
        <td>
          <div class="row-flex">
            <button type="button" class="btn btn-primary btn-sm" data-run-attack-live="${esc(a.technique_id)}" data-run-cloud="${esc(cp.toLowerCase())}" ${a.live_capability.available ? "" : "disabled"} title="${esc(a.live_capability.reason || "")}">Run Live</button>
            <button type="button" class="btn btn-secondary btn-sm" data-run-attack-synth="${esc(a.technique_id)}" data-run-cloud="${esc(cp.toLowerCase())}">Run Synth</button>
            <button type="button" class="btn btn-secondary btn-sm" data-goto-variants="${esc(a.technique_id)}" data-var-cloud="${esc(cp.toLowerCase())}">Variants</button>
            <button type="button" class="btn btn-secondary btn-sm" data-inspect-attack="${esc(a.technique_id)}">Inspect</button>
            <button type="button" class="btn btn-secondary btn-sm" data-toggle-attack="${esc(a.technique_id)}" data-next="${!a.enabled}">${a.enabled ? "Disable" : "Enable"}</button>
            ${a.custom ? `<button type="button" class="btn btn-danger btn-sm" data-del-attack="${esc(a.technique_id)}">Delete</button>` : ""}
          </div>
        </td>
      </tr>
    `;
      }
    )
    .join("");

  const addCloud = STATE.addAttackCloud || "aws";
  const addSvcOpts = Object.keys(SERVICE_OPERATIONS).filter((s) =>
    addCloud === "gcp" ? s.includes("googleapis.com") : addCloud === "azure" ? s.startsWith("Microsoft.") : (!s.includes("googleapis.com") && !s.startsWith("Microsoft."))
  );
  const defaultSvc = addCloud === "gcp" ? "iam.googleapis.com" : addCloud === "azure" ? "Microsoft.KeyVault" : "ec2";
  const defaultOps = SERVICE_OPERATIONS[defaultSvc] || [];
  const defaultOp = defaultOps[0] ? defaultOps[0].value : "describe_vpcs";
  const defaultEv = defaultOps[0] ? defaultOps[0].hint : "DescribeVpcs";

  const addPanel = STATE.showAddAttack
    ? `
      <div class="card" style="margin-bottom:16px">
        <div class="card-header">
          <h3 class="card-title">Add Custom Multi-Cloud Attack</h3>
          <button type="button" class="btn btn-ghost btn-sm" id="btn-close-add-attack">Cancel</button>
        </div>

        <div class="form-grid">
          <div class="grid grid-4">
            <div class="field">
              <label>Cloud Provider</label>
              <select id="add-cloud">
                <option value="aws" ${addCloud === "aws" ? "selected" : ""}>Amazon AWS</option>
                <option value="gcp" ${addCloud === "gcp" ? "selected" : ""}>Google Cloud (GCP)</option>
                <option value="azure" ${addCloud === "azure" ? "selected" : ""}>Microsoft Azure</option>
              </select>
            </div>
            <div class="field">
              <label>Template Preset</label>
              <select id="atk-preset">
                <option value="">Choose a preset (optional)...</option>
                <optgroup label="AWS Presets">
                  <option value="vpc_enum">AWS VPC Discovery (ec2:describe_vpcs)</option>
                  <option value="s3_probe">AWS S3 Bucket Probe (s3:head_bucket)</option>
                  <option value="secrets_enum">AWS Secrets List (secretsmanager:list_secrets)</option>
                  <option value="iam_policies">AWS IAM Policy List (iam:list_policies)</option>
                  <option value="lambda_list">AWS Lambda Functions (lambda:list_functions)</option>
                </optgroup>
                <optgroup label="GCP Presets">
                  <option value="gcp_sa_key">GCP Service Account Key Create</option>
                  <option value="gcp_secret">GCP Secret Manager Access</option>
                  <option value="gcp_gcs">GCP GCS Bucket Exfiltration</option>
                </optgroup>
                <optgroup label="Azure Presets">
                  <option value="azure_rbac">Azure RBAC Role Escalation</option>
                  <option value="azure_kv">Azure Key Vault Secret Get</option>
                  <option value="azure_vm">Azure VM Discovery</option>
                </optgroup>
              </select>
            </div>
            <div class="field">
              <label>Technique ID</label>
              ${comboHtml("add-tid", addCloud === "gcp" ? "T1098.GCP09" : addCloud === "azure" ? "T1555.AZ09" : "T9001.custom", ["T9001.custom", "T1098.GCP09", "T1555.GCP09", "T1098.AZ09", "T1555.AZ09", "T1538", "T1555.custom"], { mono: true })}
            </div>
            <div class="field">
              <label>Tactic</label>
              <select id="add-tactic">
                <option value="discovery">discovery</option>
                <option value="initial-access">initial-access</option>
                <option value="persistence">persistence</option>
                <option value="privilege-escalation">privilege-escalation</option>
                <option value="credential-access">credential-access</option>
                <option value="collection">collection</option>
                <option value="defense-evasion">defense-evasion</option>
                <option value="exfiltration">exfiltration</option>
              </select>
            </div>
          </div>

          <div class="grid grid-3">
            <div class="field">
              <label>Attack Name</label>
              <input id="add-name" placeholder="Multi-Cloud Attack Name" />
            </div>
            <div class="field">
              <label>${addCloud === "aws" ? "AWS Service (boto3)" : addCloud === "gcp" ? "GCP Service Endpoint" : "Azure Resource Provider"}</label>
              ${comboHtml("add-svc", defaultSvc, addSvcOpts, { mono: true })}
            </div>
            <div class="field">
              <label>${addCloud === "aws" ? "Boto3 Operation" : "API Method / Operation"}</label>
              ${comboHtml("add-op", defaultOp, defaultOps, { mono: true })}
            </div>
          </div>

          <div class="grid grid-3">
            <div class="field">
              <label>Audit Event Names</label>
              ${comboHtml("add-events", defaultEv, ["DescribeVpcs", "ListSecrets", "HeadBucket", "google.iam.admin.v1.CreateServiceAccountKey", "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion", "SecretGet", "Microsoft.Authorization/roleAssignments/write"], { mono: true })}
            </div>
            <div class="field">
              <label>Parameters (JSON)</label>
              ${comboHtml("add-kwargs", "{}", ["{}", '{"Bucket": "{bucket}"}', '{"Bucket": "{bucket}", "Key": "{key}"}', '{"MaxItems": 50}'], { mono: true })}
            </div>
            <div class="field">
              <label>Notes</label>
              <input id="add-notes" placeholder="Optional notes" />
            </div>
          </div>

          <div class="space-between">
            <label class="check-pill"><input type="checkbox" id="add-data-events" /> Requires S3 / Data Access Audit Events</label>
            <button type="button" class="btn btn-primary" id="btn-add-attack">Save Attack & Generate Variants</button>
          </div>
        </div>
      </div>
    `
    : "";

  root.innerHTML = `
    ${addPanel}
    <div class="card">
      <div class="card-header">
        <div class="row-flex">
          <h3 class="card-title">Attack Catalogue</h3>
          <span class="badge">${attacks.filter((a) => a.enabled).length} / ${attacks.length} enabled</span>
          <div style="width:125px">
            <select id="atk-filter-cloud">
              <option value="all" ${(STATE.attackCloud || "all") === "all" ? "selected" : ""}>All Clouds</option>
              <option value="aws" ${STATE.attackCloud === "aws" ? "selected" : ""}>AWS</option>
              <option value="gcp" ${STATE.attackCloud === "gcp" ? "selected" : ""}>GCP</option>
              <option value="azure" ${STATE.attackCloud === "azure" ? "selected" : ""}>Azure</option>
            </select>
          </div>
        </div>
        <div class="row-flex">
          <button type="button" class="btn btn-secondary btn-sm" id="btn-atk-all-synth">Run All Active (Synth)</button>
          <button type="button" class="btn btn-primary btn-sm" id="btn-atk-all-live">Run All Active LIVE</button>
          <button type="button" class="btn btn-primary btn-sm" id="btn-toggle-add-attack">
            ${STATE.showAddAttack ? "Hide Form" : "+ Add Attack"}
          </button>
        </div>
      </div>
      <div class="table-wrap table-wrap-full">
        <table class="catalogue-table">
          <thead><tr><th>Cloud &amp; ID</th><th>Name</th><th>Tactic</th><th>Audit Events</th><th>Status</th><th>Live</th><th>Variants</th><th>Actions</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById("atk-filter-cloud").onchange = (e) => {
    STATE.attackCloud = e.target.value;
    renderCurrentView();
  };
  document.getElementById("btn-toggle-add-attack").onclick = () => {
    STATE.showAddAttack = !STATE.showAddAttack;
    renderCurrentView();
  };
  const runAllActiveAttacks = async (synthetic) => {
    const enabledList = attacks.filter((a) => a.enabled);
    if (!enabledList.length) {
      toast("No enabled attacks match filter", "err");
      return;
    }
    const targetCp = (STATE.attackCloud && STATE.attackCloud !== "all")
      ? STATE.attackCloud
      : ((enabledList[0].cloud_provider || "aws").toLowerCase());
    const matchingTechs = synthetic
      ? enabledList.map((a) => a.technique_id)
      : enabledList.filter((a) => (a.cloud_provider || "aws").toLowerCase() === targetCp).map((a) => a.technique_id);
    if (!matchingTechs.length) {
      toast(`Select a cloud filter (AWS / GCP / Azure) or connect that cloud first`, "err");
      return;
    }
    try {
      const rs = (targetCp === "aws" && synthetic && (STATE.attackCloud === "all")) ? "multicloud-v1" : (targetCp === "aws" ? "baseline-v1" : "multicloud-v1");
      const job = await api("/api/campaigns/run", {
        method: "POST",
        body: JSON.stringify({
          synthetic,
          cloud_provider: synthetic && STATE.attackCloud === "all" ? "all" : targetCp,
          techniques: matchingTechs,
          sets: ["baseline", "ofat", "pairwise"],
          ruleset: rs,
          repetitions: 1,
        }),
      });
      STATE.campCloud = synthetic && STATE.attackCloud === "all" ? "all" : targetCp;
      STATE.campMode = synthetic ? "synthetic" : `live_${targetCp}`;
      await navigate("campaigns");
      attachJobStream(job.job_id);
      toast(`Launched all ${matchingTechs.length} active attacks (${synthetic ? "Synthetic" : `Live ${targetCp.toUpperCase()}`})`);
    } catch (err) {
      toast(err.message, "err");
    }
  };
  document.getElementById("btn-atk-all-synth").onclick = () => runAllActiveAttacks(true);
  document.getElementById("btn-atk-all-live").onclick = () => runAllActiveAttacks(false);

  if (STATE.showAddAttack) {
    document.getElementById("btn-close-add-attack").onclick = () => {
      STATE.showAddAttack = false;
      renderCurrentView();
    };

    document.getElementById("add-cloud").onchange = (e) => {
      STATE.addAttackCloud = e.target.value;
      renderCurrentView();
    };

    const syncServiceOps = () => {
      const rawSvc = document.getElementById("add-svc").value.trim();
      const ops = SERVICE_OPERATIONS[rawSvc] || SERVICE_OPERATIONS[rawSvc.toLowerCase()] || [];
      setComboOptions("add-op", ops);
      setComboOptions("add-events", ops.map((o) => o.hint));
    };

    document.getElementById("add-svc").onchange = () => {
      syncServiceOps();
      const rawSvc = document.getElementById("add-svc").value.trim();
      const ops = SERVICE_OPERATIONS[rawSvc] || SERVICE_OPERATIONS[rawSvc.toLowerCase()] || [];
      if (ops.length) {
        document.getElementById("add-op").value = ops[0].value;
        document.getElementById("add-events").value = ops[0].hint;
      }
    };

    document.getElementById("add-op").onchange = (e) => {
      const cp = document.getElementById("add-cloud").value;
      const ev = cp === "aws" ? toCamelEvent(e.target.value) : e.target.value;
      if (ev) document.getElementById("add-events").value = ev;
    };

    document.getElementById("atk-preset").onchange = (e) => {
      const p = ATTACK_PRESETS[e.target.value];
      if (!p) return;
      STATE.addAttackCloud = p.cloud_provider || "aws";
      document.getElementById("add-cloud").value = STATE.addAttackCloud;
      document.getElementById("add-tid").value = p.technique_id;
      document.getElementById("add-name").value = p.name;
      document.getElementById("add-tactic").value = p.tactic;
      document.getElementById("add-svc").value = p.service;
      syncServiceOps();
      document.getElementById("add-op").value = p.operation;
      document.getElementById("add-events").value = p.event_names;
      document.getElementById("add-kwargs").value = p.kwargs;
      document.getElementById("add-data-events").checked = p.requires_data_events;
    };

    document.getElementById("btn-add-attack").onclick = async () => {
      try {
        const kwargsObj = JSON.parse(document.getElementById("add-kwargs").value || "{}");
        await api("/api/attacks", {
          method: "POST",
          body: JSON.stringify({
            cloud_provider: document.getElementById("add-cloud").value,
            technique_id: document.getElementById("add-tid").value.trim(),
            name: document.getElementById("add-name").value.trim(),
            tactic: document.getElementById("add-tactic").value,
            event_names: document.getElementById("add-events").value,
            service: document.getElementById("add-svc").value.trim(),
            operation: document.getElementById("add-op").value.trim(),
            kwargs: kwargsObj,
            requires_data_events: document.getElementById("add-data-events").checked,
            notes: document.getElementById("add-notes").value.trim(),
          }),
        });
        STATE.showAddAttack = false;
        await refreshGlobalState();
        toast("Attack added & variants generated");
        await renderCurrentView();
      } catch (err) {
        toast(err.message, "err");
      }
    };
  }

  const launchQuickAttack = async (techniqueId, cloud, synthetic) => {
    try {
      const cp = String(cloud || "aws").toLowerCase();
      const rs = cp === "aws" ? "baseline-v1" : "multicloud-v1";
      const job = await api("/api/campaigns/run", {
        method: "POST",
        body: JSON.stringify({
          synthetic,
          cloud_provider: cp,
          techniques: [techniqueId],
          sets: ["baseline", "ofat"],
          ruleset: rs,
          repetitions: 1,
        }),
      });
      STATE.campCloud = cp;
      STATE.campMode = synthetic ? "synthetic" : `live_${cp}`;
      closeDrawer();
      await navigate("campaigns");
      attachJobStream(job.job_id);
      toast(`${synthetic ? "Synthetic" : "Live"} campaign started for ${techniqueId}`);
    } catch (err) {
      toast(err.message, "err");
    }
  };

  root.querySelectorAll("[data-run-attack-live]").forEach((b) => {
    b.onclick = () => launchQuickAttack(b.dataset.runAttackLive, b.dataset.runCloud, false);
  });
  root.querySelectorAll("[data-run-attack-synth]").forEach((b) => {
    b.onclick = () => launchQuickAttack(b.dataset.runAttackSynth, b.dataset.runCloud, true);
  });
  root.querySelectorAll("[data-goto-variants]").forEach((b) => {
    b.onclick = () => {
      STATE.varFilterCloud = b.dataset.varCloud || "all";
      STATE.varFilterTech = b.dataset.gotoVariants;
      navigate("variants");
    };
  });

  root.querySelectorAll("[data-inspect-attack]").forEach((b) => {
    b.onclick = () => {
      const atk = attacks.find((x) => x.technique_id === b.dataset.inspectAttack);
      if (!atk) return;
      const cp = (atk.cloud_provider || "aws").toLowerCase();
      openDrawer(
        "ATTACK",
        `${atk.technique_id} — ${atk.name}`,
        `
        <div class="form-grid">
          <div><span class="badge">${esc(cp.toUpperCase())}</span> <span class="badge ${atk.enabled ? "ok" : "warn"}">${atk.enabled ? "Enabled" : "Disabled"}</span> <span class="badge ${atk.live_capability.available ? "ok" : "warn"}">${esc(atk.live_capability.reason)}</span></div>
          <div class="row-flex">
            <button type="button" class="btn btn-primary btn-sm" id="btn-atk-drawer-live" ${atk.live_capability.available ? "" : "disabled"}>Run Live (${esc(cp.toUpperCase())})</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-atk-drawer-synth">Run Synthetic</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-atk-drawer-vars">View ${atk.variant_count} Variants →</button>
          </div>
          <div class="field"><label>Executor</label><div class="mono">${esc(atk.executor)} (${esc(atk.executor_ref || "-")})</div></div>
          <div class="field"><label>Audit Events</label><div class="mono">${esc(atk.event_names.join(", "))}</div></div>
          <div class="field"><label>Required Actions / Permissions</label><pre class="terminal">${esc(atk.required_actions.join("\n"))}</pre></div>
          <div class="field"><label>Success Verification</label><pre class="terminal">${esc(JSON.stringify(atk.success_check, null, 2))}</pre></div>
          ${atk.api_calls?.length ? `<div class="field"><label>API Calls</label><pre class="terminal">${esc(JSON.stringify(atk.api_calls, null, 2))}</pre></div>` : ""}
          <div class="field"><label>Mapped Sigma Rules (${atk.mapped_rules.length})</label>
            <pre class="terminal">${esc(atk.mapped_rules.map((r) => `[${r.ruleset_version}] ${r.native_id} (${r.level}): ${r.title}`).join("\n") || "None mapped yet.")}</pre>
          </div>
        </div>
      `
      );
      const bl = document.getElementById("btn-atk-drawer-live");
      if (bl) bl.onclick = () => launchQuickAttack(atk.technique_id, cp, false);
      const bs = document.getElementById("btn-atk-drawer-synth");
      if (bs) bs.onclick = () => launchQuickAttack(atk.technique_id, cp, true);
      const bv = document.getElementById("btn-atk-drawer-vars");
      if (bv) {
        bv.onclick = () => {
          closeDrawer();
          STATE.varFilterCloud = cp;
          STATE.varFilterTech = atk.technique_id;
          navigate("variants");
        };
      }
    };
  });

  root.querySelectorAll("[data-toggle-attack]").forEach((b) => {
    b.onclick = async () => {
      await api(`/api/attacks/${encodeURIComponent(b.dataset.toggleAttack)}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: b.dataset.next === "true" }),
      });
      await refreshGlobalState();
      toast(`Updated ${b.dataset.toggleAttack}`);
      await renderCurrentView();
    };
  });

  root.querySelectorAll("[data-del-attack]").forEach((b) => {
    b.onclick = async () => {
      if (!confirm(`Delete custom attack ${b.dataset.delAttack}?`)) return;
      await api(`/api/attacks/${encodeURIComponent(b.dataset.delAttack)}`, { method: "DELETE" });
      await refreshGlobalState();
      toast(`Deleted ${b.dataset.delAttack}`);
      await renderCurrentView();
    };
  });
}

/* ------------------------------------------------------------------ */
/* 5. Variants                                                        */
/* ------------------------------------------------------------------ */

async function renderVariants(root) {
  const qs = new URLSearchParams({ limit: "150" });
  if (STATE.varFilterCloud && STATE.varFilterCloud !== "all") qs.set("cloud_provider", STATE.varFilterCloud);
  if (STATE.varFilterTech) qs.set("technique_id", STATE.varFilterTech);
  if (STATE.varFilterSet) qs.set("variant_set", STATE.varFilterSet);
  const [v, atkRes] = await Promise.all([api(`/api/variants?${qs.toString()}`), api("/api/attacks")]);
  STATE.variantsData = v;
  const cov = v.coverage || {};
  const lc = cov.level_coverage || {};
  const pc = cov.pair_coverage || {};
  const activeTechs = (atkRes.attacks || []).filter(
    (a) => a.enabled && (!STATE.varFilterCloud || STATE.varFilterCloud === "all" || (a.cloud_provider || "aws") === STATE.varFilterCloud)
  );

  const techFilterOpts = [`<option value="">All Techniques</option>`]
    .concat(
      activeTechs.map(
        (t) => `<option value="${esc(t.technique_id)}" ${STATE.varFilterTech === t.technique_id ? "selected" : ""}>[${esc((t.cloud_provider || "aws").toUpperCase())}] ${esc(t.technique_id)} — ${esc(t.name)}</option>`
      )
    )
    .join("");

  const setFilterOpts = ["", "baseline", "ofat", "pairwise", "benign"]
    .map(
      (s) => `<option value="${s}" ${STATE.varFilterSet === s ? "selected" : ""}>${s || "All Sets"}</option>`
    )
    .join("");

  const factorRows = Object.entries(v.factors || {})
    .map(
      ([name, info]) => `
      <tr>
        <td class="mono"><strong>${esc(name)}</strong></td>
        <td class="mono">${esc(info.baseline)}</td>
        <td class="mono small-text">${esc(info.levels.join(", "))}</td>
        <td class="mono small-text">${esc(info.surface.join(", "))}</td>
      </tr>
    `
    )
    .join("");

  const varRows = (v.variants || [])
    .map(
      (row) => `
      <tr class="clickable" data-inspect-variant="${esc(row.variant_id)}">
        <td class="mono"><strong>${esc(row.variant_id)}</strong></td>
        <td><span class="badge">${esc((row.cloud_provider || "aws").toUpperCase())}</span></td>
        <td class="mono">${esc(row.technique_id)}</td>
        <td><span class="badge ${row.variant_set === "baseline" ? "info" : row.variant_set === "benign" ? "ok" : ""}">${esc(row.variant_set)}</span></td>
        <td class="mono small-text">${esc(Object.entries(row.factor_levels).map(([k, val]) => `${k}=${val}`).join(" · "))}</td>
        <td class="mono small-text">${esc((row.expected_surface || []).join(", ") || "-")}</td>
        <td>
          <div class="row-flex">
            <button type="button" class="btn btn-primary btn-sm" data-run-var-live="${esc(row.variant_id)}" data-var-cloud="${esc((row.cloud_provider || "aws").toLowerCase())}" data-var-tech="${esc(row.technique_id)}">Live</button>
            <button type="button" class="btn btn-secondary btn-sm" data-run-var-synth="${esc(row.variant_id)}" data-var-cloud="${esc((row.cloud_provider || "aws").toLowerCase())}" data-var-tech="${esc(row.technique_id)}">Synth</button>
          </div>
        </td>
      </tr>
    `
    )
    .join("");

  root.innerHTML = `
    <div class="card" style="margin-bottom:16px">
      <div class="space-between">
        <div class="row-flex">
          <div>
            <div class="kpi-label">Variants</div>
            <div class="kpi-value mono">${v.total}</div>
          </div>
          <div style="padding-left:18px;border-left:1px solid var(--border-light)">
            <div class="kpi-label">Level Coverage</div>
            <div class="kpi-value mono">${pct(lc.ratio)}</div>
          </div>
          <div style="padding-left:18px;border-left:1px solid var(--border-light)">
            <div class="kpi-label">Pairwise Min</div>
            <div class="kpi-value mono">${pct(pc.min_ratio)}</div>
          </div>
        </div>

        <div class="row-flex">
          <div class="field" style="width:130px">
            <label>Seed</label>
            ${comboHtml("var-seed", "2026", ["2026", "20261119", "42"], { type: "number" })}
          </div>
          <div class="field" style="width:120px">
            <label>Holdout / Tech</label>
            <select id="var-holdout">
              ${[1, 2, 3, 4, 5, 8].map((n) => `<option value="${n}" ${n === 3 ? "selected" : ""}>${n}</option>`).join("")}
            </select>
          </div>
          <label class="check-pill" style="margin-top:18px"><input type="checkbox" id="var-pairwise" checked /> Pairwise</label>
          <button type="button" class="btn btn-primary" style="margin-top:18px" id="btn-gen-variants">Generate All 3 Clouds</button>
        </div>
      </div>
    </div>

    <details class="fold" style="margin-bottom:16px">
      <summary>Factor Definitions (5 Axes)</summary>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Factor</th><th>Baseline</th><th>Levels</th><th>Audit Telemetry Surface</th></tr></thead>
          <tbody>${factorRows}</tbody>
        </table>
      </div>
    </details>

    <div class="card">
      <div class="card-header">
        <div class="row-flex">
          <div class="field" style="width:125px">
            <select id="var-filter-cloud">
              <option value="all" ${(STATE.varFilterCloud || "all") === "all" ? "selected" : ""}>All Clouds</option>
              <option value="aws" ${STATE.varFilterCloud === "aws" ? "selected" : ""}>AWS</option>
              <option value="gcp" ${STATE.varFilterCloud === "gcp" ? "selected" : ""}>GCP</option>
              <option value="azure" ${STATE.varFilterCloud === "azure" ? "selected" : ""}>Azure</option>
            </select>
          </div>
          <div class="field" style="width:240px">
            <select id="var-filter-tech">${techFilterOpts}</select>
          </div>
          <div class="field" style="width:140px">
            <select id="var-filter-set">${setFilterOpts}</select>
          </div>
        </div>
        <div class="row-flex">
          <span class="small-text">Showing ${(v.variants || []).length} of ${v.filtered}</span>
          <button type="button" class="btn btn-secondary btn-sm" id="btn-var-run-synth">Run All Filtered (${v.filtered}) — Synthetic</button>
          <button type="button" class="btn btn-primary btn-sm" id="btn-var-run-live">Run All Filtered — LIVE (Cloud)</button>
        </div>
      </div>
      <div class="table-wrap table-wrap-full">
        <table>
          <thead><tr><th>Variant ID</th><th>Cloud</th><th>Technique</th><th>Set</th><th>Factors</th><th>Expected Log Change</th><th>Execute</th></tr></thead>
          <tbody>${varRows || `<tr><td colspan="7" class="muted-text">No variants found. Click Generate All 3 Clouds above.</td></tr>`}</tbody>
        </table>
      </div>
    </div>
  `;

  const launchVariantBatch = async (variantIds, cloudFilter, synthetic, explicitSets = null, explicitTechs = null) => {
    try {
      const ids = variantIds || [];
      if (!ids.length && (!explicitTechs || !explicitTechs.length) && !explicitSets) {
        toast("No variants match the current filter", "err");
        return;
      }
      const cp = cloudFilter && cloudFilter !== "all" ? cloudFilter : "all";
      const techList = explicitTechs || Array.from(new Set((v.variants || []).filter((x) => ids.includes(x.variant_id)).map((x) => x.technique_id)));
      const rs = cp === "aws" ? "baseline-v1" : "multicloud-v1";
      const bodyPayload = {
        synthetic,
        cloud_provider: cp,
        techniques: techList,
        sets: explicitSets || ["all", "benign"],
        ruleset: rs,
        repetitions: 1,
      };
      if (ids.length) bodyPayload.variant_ids = ids;
      const job = await api("/api/campaigns/run", {
        method: "POST",
        body: JSON.stringify(bodyPayload),
      });
      STATE.campCloud = cp;
      STATE.campMode = synthetic ? "synthetic" : (cp === "all" ? "live_gcp" : `live_${cp}`);
      closeDrawer();
      await navigate("campaigns");
      attachJobStream(job.job_id);
      toast(`${synthetic ? "Synthetic" : "Live"} execution started`);
    } catch (err) {
      toast(err.message, "err");
    }
  };

  document.getElementById("var-filter-cloud").onchange = (e) => {
    STATE.varFilterCloud = e.target.value;
    STATE.varFilterTech = "";
    renderCurrentView();
  };
  document.getElementById("var-filter-tech").onchange = (e) => {
    STATE.varFilterTech = e.target.value;
    renderCurrentView();
  };
  document.getElementById("var-filter-set").onchange = (e) => {
    STATE.varFilterSet = e.target.value;
    renderCurrentView();
  };

  document.getElementById("btn-var-run-synth").onclick = () => {
    const fCloud = STATE.varFilterCloud || "all";
    const fTechs = STATE.varFilterTech ? [STATE.varFilterTech] : activeTechs.map((t) => t.technique_id);
    const fSets = STATE.varFilterSet ? [STATE.varFilterSet] : ["baseline", "ofat", "pairwise"];
    launchVariantBatch([], fCloud, true, fSets, fTechs);
  };
  document.getElementById("btn-var-run-live").onclick = () => {
    const first = (v.variants || [])[0];
    const cp = STATE.varFilterCloud && STATE.varFilterCloud !== "all" ? STATE.varFilterCloud : ((first && first.cloud_provider) || "gcp");
    const cloudTechs = STATE.varFilterTech
      ? [STATE.varFilterTech]
      : activeTechs.filter((t) => (t.cloud_provider || "aws") === cp).map((t) => t.technique_id);
    if (!cloudTechs.length) {
      toast(`Filter or select a single cloud (AWS / GCP / Azure) before running live`, "err");
      return;
    }
    const fSets = STATE.varFilterSet ? [STATE.varFilterSet] : ["baseline", "ofat", "pairwise"];
    launchVariantBatch([], cp, false, fSets, cloudTechs);
  };

  document.getElementById("btn-gen-variants").onclick = async (e) => {
    e.target.disabled = true;
    try {
      const out = await api("/api/variants/generate", {
        method: "POST",
        body: JSON.stringify({
          master_seed: Number(document.getElementById("var-seed").value || 2026),
          holdout_per_technique: Number(document.getElementById("var-holdout").value || 3),
          include_pairwise: document.getElementById("var-pairwise").checked,
          include_multicloud: true,
        }),
      });
      await refreshGlobalState();
      toast(`Generated ${out.variants} attack + ${out.benign} benign variants`);
      await renderCurrentView();
    } catch (err) {
      toast(err.message, "err");
    } finally {
      e.target.disabled = false;
    }
  };

  root.querySelectorAll("[data-run-var-live]").forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      launchVariantBatch([btn.dataset.runVarLive], btn.dataset.varCloud || "gcp", false);
    };
  });
  root.querySelectorAll("[data-run-var-synth]").forEach((btn) => {
    btn.onclick = (e) => {
      e.stopPropagation();
      launchVariantBatch([btn.dataset.runVarSynth], btn.dataset.varCloud || "gcp", true);
    };
  });

  root.querySelectorAll("[data-inspect-variant]").forEach((tr) => {
    tr.onclick = () => {
      const row = (v.variants || []).find((x) => x.variant_id === tr.dataset.inspectVariant);
      if (!row) return;
      const cp = (row.cloud_provider || "aws").toLowerCase();
      openDrawer(
        "VARIANT",
        row.variant_id,
        `<div class="form-grid">
          <div class="row-flex">
            <button type="button" class="btn btn-primary btn-sm" id="btn-dv-live">Run This Variant LIVE (${esc(cp.toUpperCase())})</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-dv-synth">Run Synthetic</button>
          </div>
          <pre class="terminal">${esc(JSON.stringify(row, null, 2))}</pre>
        </div>`
      );
      document.getElementById("btn-dv-live").onclick = () => launchVariantBatch([row.variant_id], cp, false);
      document.getElementById("btn-dv-synth").onclick = () => launchVariantBatch([row.variant_id], cp, true);
    };
  });
}

/* ------------------------------------------------------------------ */
/* 6. Campaigns                                                       */
/* ------------------------------------------------------------------ */

async function renderCampaigns(root) {
  const [attacksRes, clPreview, toolsSt] = await Promise.all([
    api("/api/attacks"),
    api(`/api/closed-loop/preview?mode=${encodeURIComponent(STATE.closedLoopMode || "both")}&cloud_provider=${encodeURIComponent(STATE.closedLoopCloud || "all")}`),
    api("/api/tools/status"),
  ]);
  STATE.attacksData = attacksRes;
  STATE.closedLoopPreview = clPreview;
  STATE.toolsStatus = toolsSt;
  if (!STATE.closedLoopReport && clPreview.last_report) {
    STATE.closedLoopReport = clPreview.last_report;
  }
  const campCloud = STATE.campCloud || "all";
  const allEnabled = (STATE.attacksData.attacks || []).filter((a) => a.enabled);
  const enabledAttacks = allEnabled.filter((a) => campCloud === "all" || (a.cloud_provider || "aws") === campCloud);
  const conns = STATE.app.connections || {};
  const conn = conns.aws || STATE.app.connection || {};
  const rulesets = STATE.app.db?.rulesets || [];
  const clVectors = clPreview.vectors || [];
  const clReport = STATE.closedLoopReport;
  const tools = toolsSt.tools || [];
  const cfInfo = toolsSt.cloudfox_inventory || {};

  const techChecks = enabledAttacks
    .map(
      (a) => `
      <label class="check-pill">
        <input type="checkbox" class="camp-tech" value="${esc(a.technique_id)}" data-cloud="${esc(a.cloud_provider || "aws")}" checked />
        <span class="badge">${esc((a.cloud_provider || "aws").toUpperCase())}</span>
        <span class="mono">${esc(a.technique_id)}</span>
        <span class="small-text">${esc(a.name)}</span>
      </label>
    `
    )
    .join("");

  const campConnGcp = conns.gcp || {};
  const campConnAz = conns.azure || {};
  const liveStatusLines = [
    conn.connected
      ? `AWS ${conn.account_id}: ${(conn.descriptor || {}).read_only_mode ? "Read-Only SIEM (Blocked)" : "Sandbox Ready"}`
      : "AWS: Offline",
    campConnGcp.connected
      ? `GCP ${(campConnGcp.identity || {}).project_id || ""}: ${(campConnGcp.descriptor || {}).read_only_mode ? "Read-Only SIEM (Uncheck in Connections to allow live variants)" : "Sandbox Live Ready"}`
      : "GCP: Offline",
    campConnAz.connected
      ? `Azure ${(campConnAz.identity || {}).subscription_id || ""}: ${(campConnAz.descriptor || {}).read_only_mode ? "Read-Only SIEM (Blocked)" : "Sandbox Live Ready"}`
      : "Azure: Offline",
  ].join(" · ");

  root.innerHTML = `
    <div class="form-grid">
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Run Configuration</h3>
          <div style="width:125px">
            <select id="camp-cloud">
              <option value="all" ${campCloud === "all" ? "selected" : ""}>All Clouds</option>
              <option value="aws" ${campCloud === "aws" ? "selected" : ""}>AWS</option>
              <option value="gcp" ${campCloud === "gcp" ? "selected" : ""}>GCP</option>
              <option value="azure" ${campCloud === "azure" ? "selected" : ""}>Azure</option>
            </select>
          </div>
        </div>

        <div class="form-grid">
          <div class="grid grid-4">
            <div class="field">
              <label>Preset</label>
              <select id="camp-preset">
                <option value="custom">Custom Selection</option>
                <option value="all_live_cloud">All Live Attack Variants — Selected Cloud / Project</option>
                <option value="live_gcp_safe">Live GCP Safe Variant Pack (Storage, Secret, Discovery)</option>
                <option value="live_azure_safe">Live Azure Safe Variant Pack (Compute, KV, RBAC)</option>
                <option value="quick_gcp">Quick GCP Sample (T1098.GCP01 · Synthetic)</option>
                <option value="quick">Quick AWS Sample (T1530 · Synthetic)</option>
                <option value="quick_azure">Quick Azure Sample (T1555.AZ06 · Synthetic)</option>
                <option value="full">Full Multi-Cloud Benchmark (All Active)</option>
                <option value="discovery">Discovery Only (T1087.004, T1526, T1580, .GCP01, .AZ01)</option>
              </select>
            </div>
            <div class="field">
              <label>Execution Mode</label>
              <select id="camp-mode">
                <option value="synthetic" ${STATE.campMode === "synthetic" ? "selected" : ""}>Synthetic Rehearsal (Offline · AWS · GCP · Azure)</option>
                <option value="live_gcp" ${STATE.campMode === "live_gcp" ? "selected" : ""}>Live GCP Sandbox (Real APIs + Cloud Audit Logs)</option>
                <option value="live_aws" ${STATE.campMode === "live_aws" ? "selected" : ""}>Live AWS Sandbox (Real APIs + CloudTrail)</option>
                <option value="live_azure" ${STATE.campMode === "live_azure" ? "selected" : ""}>Live Azure Sandbox (Real ARM/KV + Activity Logs)</option>
              </select>
            </div>
            <div class="field">
              <label>Ruleset</label>
              <select id="camp-ruleset">
                ${(rulesets.length ? rulesets : [{ ruleset_version: "baseline-v1" }, { ruleset_version: "improved-v1" }])
      .map((r) => `<option value="${esc(r.ruleset_version)}">${esc(r.ruleset_version)}</option>`)
      .join("")}
              </select>
            </div>
            <div class="field">
              <label>Repetitions</label>
              <select id="camp-reps">
                <option value="1" selected>1</option>
                <option value="2">2</option>
                <option value="3">3</option>
                <option value="5">5</option>
              </select>
            </div>
          </div>

          <div id="camp-live-warn" class="notice warn ${STATE.campMode === "synthetic" ? "hidden" : ""}">
            ${esc(liveStatusLines)} — Only target your own dedicated sandbox project/account/subscription (never production).
          </div>

          <div class="field">
            <div class="space-between">
              <label>Techniques (${enabledAttacks.length} active)</label>
              <div class="row-flex">
                <button type="button" class="btn btn-ghost btn-sm" id="camp-tech-all">All</button>
                <button type="button" class="btn btn-ghost btn-sm" id="camp-tech-none">None</button>
              </div>
            </div>
            <div class="check-group">${techChecks || `<span class="muted-text">No enabled attacks.</span>`}</div>
          </div>

          <div class="space-between" style="margin-top:4px">
            <div class="row-flex">
              <span class="small-text" style="font-weight:600">Variant Sets:</span>
              ${["baseline", "ofat", "pairwise", "benign"]
      .map(
        (s) => `<label class="check-pill"><input type="checkbox" class="camp-set" value="${s}" ${s !== "benign" ? "checked" : ""} /> <span class="mono">${s}</span></label>`
      )
      .join("")}
            </div>
            <div class="row-flex">
              <label class="check-pill"><input type="checkbox" id="camp-force" /> Force re-run</label>
              <button type="button" class="btn btn-primary" id="btn-launch-camp">Launch Campaign</button>
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="row-flex">
            <span class="dot ${STATE.jobStatus === "running" ? "live-pulse" : (STATE.jobStatus === "completed" ? "" : "muted")}" id="camp-live-dot"></span>
            <h3 class="card-title">Real-Time Live Execution &amp; Detection Stream</h3>
            <span class="badge" id="camp-live-counters">${STATE.jobProgress?.completed || 0} / ${STATE.jobProgress?.total || 0} trials · ${STATE.jobProgress?.detected || 0} detected · ${STATE.jobProgress?.evaded || 0} evaded</span>
          </div>
          <div class="legend-row">
            <span><span class="legend-dot" style="background:var(--ok)"></span>Detected</span>
            <span><span class="legend-dot" style="background:#cf222e"></span>Evaded</span>
            <span><span class="legend-dot" style="background:#1f2328"></span>Cumulative Rate %</span>
          </div>
        </div>
        <div id="camp-live-chart">${renderLiveCampaignSvg(STATE.jobProgress, STATE.jobSeries)}</div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="row-flex">
            <h3 class="card-title">Campaign Execution Output</h3>
            <span class="badge ${STATE.jobStatus === "completed" ? "ok" : STATE.jobStatus === "failed" ? "err" : ""}" id="camp-job-badge">${esc(STATE.jobStatus.toUpperCase())}</span>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-primary btn-sm" id="btn-camp-report">View / Export Outcome Report</button>
            <button type="button" class="btn btn-secondary btn-sm" data-goto="logs">Inspect Logs &amp; Alerts →</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-camp-expand">${STATE.campExpanded ? "Collapse Output" : "Expand Full Screen"}</button>
          </div>
        </div>
        <div class="terminal terminal-tall ${STATE.campExpanded ? "terminal-expanded" : ""}" id="camp-job-term">${STATE.jobLines.length ? STATE.jobLines.map(esc).join("\n") : "Configure parameters above and click Launch Campaign. Live streaming output appears here in full width."
    }</div>
      </div>
    </div>

    <div class="card" style="margin-top:16px" id="closed-loop-card">
      <div class="card-header">
        <div class="row-flex">
          <h3 class="card-title">Closed-Loop Variant Engine</h3>
          <span class="badge">${clVectors.length} queued vectors</span>
          ${cfInfo.loaded ? `<span class="badge ok">CloudFox: ${esc(cfInfo.total_resources)} resources</span>` : ""}
        </div>
        <div class="row-flex">
          <div style="width:120px">
            <select id="cl-cloud">
              <option value="all" ${(STATE.closedLoopCloud || "all") === "all" ? "selected" : ""}>All Clouds</option>
              <option value="aws" ${STATE.closedLoopCloud === "aws" ? "selected" : ""}>AWS</option>
              <option value="gcp" ${STATE.closedLoopCloud === "gcp" ? "selected" : ""}>GCP</option>
              <option value="azure" ${STATE.closedLoopCloud === "azure" ? "selected" : ""}>Azure</option>
            </select>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" id="btn-cl-preview">Preview Vectors</button>
          <button type="button" class="btn btn-primary btn-sm" id="btn-cl-run">Run Closed-Loop</button>
        </div>
      </div>

      <div class="grid grid-3" style="margin-bottom:12px">
        <div class="field">
          <label>Target Source</label>
          <select id="cl-mode">
            <option value="both" ${STATE.closedLoopMode === "both" ? "selected" : ""}>Both (Alerts + Resources)</option>
            <option value="from_alerts" ${STATE.closedLoopMode === "from_alerts" ? "selected" : ""}>Flagged Alerts & Logs Only</option>
            <option value="from_resources" ${STATE.closedLoopMode === "from_resources" ? "selected" : ""}>Discovered / CloudFox Resources Only</option>
          </select>
        </div>
        <div class="field">
          <label>Harden Ruleset</label>
          <label class="check-pill" style="margin-top:4px"><input type="checkbox" id="cl-enhance" checked /> Auto-Harden Misses -> enhanced-v1</label>
        </div>
        <div class="field">
          <label>Variant Depth</label>
          <label class="check-pill" style="margin-top:4px"><input type="checkbox" id="cl-pairwise" /> Include Pairwise Matrix</label>
        </div>
      </div>

      ${clVectors.length
        ? `<div class="table-wrap" style="max-height:210px;overflow:auto;margin-bottom:12px">
            <table>
              <thead><tr><th>Source</th><th>Type</th><th>Technique</th><th>Action / Probe</th><th>Target</th><th>Reason</th></tr></thead>
              <tbody>
                ${clVectors
                  .map(
                    (v) => `
                  <tr>
                    <td><span class="badge">${esc(v.source_origin === "from_alerts" ? "Alert" : "Resource")}</span> <span class="badge">${esc((v.cloud_provider || "aws").toUpperCase())}</span></td>
                    <td><span class="badge">${esc(v.traffic_kind)}</span></td>
                    <td class="mono">${esc(v.technique_id)}</td>
                    <td class="mono small-text">${esc(v.service)}.${esc(v.operation)}</td>
                    <td class="mono small-text">${esc(v.target_resource)}</td>
                    <td class="small-text muted-text">${esc(v.reason)}</td>
                  </tr>`
                  )
                  .join("")}
              </tbody>
            </table>
          </div>`
        : `<div class="muted-text small-text" style="margin-bottom:12px">No vectors found for "${esc(STATE.closedLoopMode)}". Trigger proxy/sample alerts or bind/import CloudFox resources.</div>`
      }

      ${clReport && clReport.summary
        ? `<div class="card" style="background:var(--surface-2,rgba(255,255,255,.02));padding:12px;margin-bottom:12px">
            <div class="space-between" style="margin-bottom:8px">
              <strong class="mono small-text">Last Run: ${esc(clReport.loop_run_id)} (${esc(clReport.mode)})</strong>
              <div class="row-flex">
                <span class="badge">Before: ${esc(clReport.summary.before_rate)}%</span>
                <span class="badge ${Number(clReport.summary.after_rate) >= Number(clReport.summary.before_rate) ? "ok" : "warn"}">After: ${esc(clReport.summary.after_rate)}%</span>
                <span class="badge">${esc(clReport.summary.rules_generated || 0)} rules added</span>
              </div>
            </div>
            <div class="table-wrap" style="max-height:220px;overflow:auto">
              <table>
                <thead><tr><th>Vector</th><th>Variants</th><th>Before</th><th>After</th><th>Dynamic Hits</th><th>Status</th></tr></thead>
                <tbody>
                  ${(clReport.vectors || [])
                    .map(
                      (vr) => `
                    <tr>
                      <td class="mono small-text">${esc(vr.service)}.${esc(vr.operation)} <span class="muted-text">(${esc(vr.technique_id)})</span></td>
                      <td class="mono">${esc(vr.variants_tested)}</td>
                      <td class="mono">${esc(vr.before_rate)}%</td>
                      <td class="mono">${esc(vr.after_rate)}%</td>
                      <td class="mono">${esc(vr.dynamic_detected)}</td>
                      <td>${vr.hardened_rule ? `<span class="badge ok">Hardened</span>` : vr.evaded_after > 0 ? `<span class="badge warn">${esc(vr.evaded_after)} missed</span>` : `<span class="badge ok">Covered</span>`}</td>
                    </tr>`
                    )
                    .join("")}
                </tbody>
              </table>
            </div>
          </div>`
        : ""
      }

      <details class="fold">
        <summary>Optional Recon Tools (CloudFox JSON, Pacu Read-Only, Stratus)</summary>
        <div class="form-grid" style="margin-top:10px">
          <div class="row-flex" style="flex-wrap:wrap;gap:6px">
            ${tools
              .map(
                (t) => `<span class="badge ${t.installed ? "ok" : ""}" title="${esc(t.role)}">${esc(t.name)}: ${t.installed ? "installed" : "lazy-absent"}</span>`
              )
              .join("")}
          </div>
          <div class="grid grid-2">
            <div class="field">
              <label>Import Recon Inventory JSON</label>
              <div class="row-flex" style="margin-bottom:6px">
                <select id="cf-format">
                  <option value="cloudfox">CloudFox (AWS JSON)</option>
                  <option value="scoutsuite">ScoutSuite (AWS / GCP / Azure JSON)</option>
                </select>
              </div>
              <textarea id="cf-json-input" rows="3" placeholder='{"buckets":["prod-bucket"],"iam_roles":["AdminRole"],"secrets":["db-cred"]}'></textarea>
              <div class="space-between" style="margin-top:6px">
                <label class="check-pill"><input type="checkbox" id="cf-apply-bind" /> Apply first AWS targets to Bound Resources</label>
                <button type="button" class="btn btn-secondary btn-sm" id="btn-cf-import">Import Recon JSON</button>
              </div>
            </div>
            <div class="field">
              <label>Optional Pacu Read-Only Check (if installed)</label>
              <div class="row-flex">
                <select id="pacu-mod">
                  ${(toolsSt.allowed_pacu_modules || ["iam__enum_permissions", "iam__enum_users_roles_customers_policies", "ec2__enum", "s3__enum"])
                    .map((m) => `<option value="${esc(m)}">${esc(m)}</option>`)
                    .join("")}
                </select>
                <button type="button" class="btn btn-secondary btn-sm" id="btn-pacu-run">Run Recon</button>
              </div>
              <div class="small-text muted-text" id="pacu-status-msg" style="margin-top:6px">Zero startup overhead. Destructive Pacu modules are blocked.</div>
            </div>
          </div>
        </div>
      </details>
    </div>
  `;

  document.getElementById("camp-cloud").onchange = (e) => {
    STATE.campCloud = e.target.value;
    renderCurrentView();
  };

  document.getElementById("camp-mode").onchange = (e) => {
    STATE.campMode = e.target.value;
    if (e.target.value === "live_gcp") {
      STATE.campCloud = "gcp";
      renderCurrentView();
      return;
    } else if (e.target.value === "live_aws") {
      STATE.campCloud = "aws";
      renderCurrentView();
      return;
    } else if (e.target.value === "live_azure") {
      STATE.campCloud = "azure";
      renderCurrentView();
      return;
    }
    document.getElementById("camp-live-warn").classList.toggle("hidden", e.target.value === "synthetic");
  };

  const campReportBtn = document.getElementById("btn-camp-report");
  if (campReportBtn) {
    campReportBtn.onclick = () => {
      const latestRun = STATE.lastRunId || ((STATE.app.db?.run_list || [])[0] || {}).run_id || "";
      const rs = document.getElementById("camp-ruleset")?.value || "baseline-v1";
      openOutcomeReportDrawer({
        runId: latestRun,
        ruleset: rs,
        improved: rs !== "baseline-v1" ? rs : "improved-v1",
        cloudProvider: STATE.campCloud || "all",
      });
    };
  }

  const expandBtn = document.getElementById("btn-camp-expand");
  if (expandBtn) {
    expandBtn.onclick = () => {
      STATE.campExpanded = !STATE.campExpanded;
      const el = document.getElementById("camp-job-term");
      if (el) el.classList.toggle("terminal-expanded", STATE.campExpanded);
      expandBtn.textContent = STATE.campExpanded ? "Collapse Output" : "Expand Full Screen";
    };
  }

  document.getElementById("camp-tech-all").onclick = () => {
    root.querySelectorAll(".camp-tech").forEach((c) => (c.checked = true));
  };
  document.getElementById("camp-tech-none").onclick = () => {
    root.querySelectorAll(".camp-tech").forEach((c) => (c.checked = false));
  };

  document.getElementById("camp-preset").onchange = (e) => {
    const val = e.target.value;
    if (val === "all_live_cloud") {
      const targetCp = (STATE.campCloud && STATE.campCloud !== "all")
        ? STATE.campCloud
        : (campConnGcp.connected ? "gcp" : campConnAz.connected ? "azure" : "aws");
      STATE.campCloud = targetCp;
      STATE.campMode = `live_${targetCp}`;
      renderCurrentView().then(() => {
        const ps = document.getElementById("camp-preset");
        if (ps) ps.value = "custom";
        const rs = document.getElementById("camp-ruleset");
        if (rs && rs.querySelector('option[value="multicloud-v1"]')) rs.value = targetCp === "aws" ? "baseline-v1" : "multicloud-v1";
        root.querySelectorAll(".camp-tech").forEach((c) => (c.checked = true));
        root.querySelectorAll(".camp-set").forEach((c) => (c.checked = c.value !== "benign"));
      });
      return;
    }
    if (val === "live_gcp_safe") {
      STATE.campMode = "live_gcp";
      document.getElementById("camp-mode").value = "live_gcp";
      if (document.getElementById("camp-ruleset").querySelector('option[value="multicloud-v1"]')) {
        document.getElementById("camp-ruleset").value = "multicloud-v1";
      }
      root.querySelectorAll(".camp-tech").forEach((c) => (c.checked = ["T1530.GCP01", "T1555.GCP06", "T1580.GCP01"].includes(c.value)));
      root.querySelectorAll(".camp-set").forEach((c) => (c.checked = ["baseline", "ofat"].includes(c.value)));
    } else if (val === "live_azure_safe") {
      STATE.campMode = "live_azure";
      document.getElementById("camp-mode").value = "live_azure";
      if (document.getElementById("camp-ruleset").querySelector('option[value="multicloud-v1"]')) {
        document.getElementById("camp-ruleset").value = "multicloud-v1";
      }
      root.querySelectorAll(".camp-tech").forEach((c) => (c.checked = ["T1580.AZ01", "T1555.AZ06", "T1098.AZ03"].includes(c.value)));
      root.querySelectorAll(".camp-set").forEach((c) => (c.checked = ["baseline", "ofat"].includes(c.value)));
    } else if (val === "quick") {
      STATE.campMode = "synthetic";
      document.getElementById("camp-mode").value = "synthetic";
      root.querySelectorAll(".camp-tech").forEach((c) => (c.checked = c.value === "T1530"));
      root.querySelectorAll(".camp-set").forEach((c) => (c.checked = c.value !== "benign"));
    } else if (val === "quick_gcp") {
      STATE.campMode = "synthetic";
      document.getElementById("camp-mode").value = "synthetic";
      if (document.getElementById("camp-ruleset").querySelector('option[value="multicloud-v1"]')) {
        document.getElementById("camp-ruleset").value = "multicloud-v1";
      }
      root.querySelectorAll(".camp-tech").forEach((c) => (c.checked = c.value === "T1098.GCP01"));
      root.querySelectorAll(".camp-set").forEach((c) => (c.checked = c.value !== "benign"));
    } else if (val === "quick_azure") {
      STATE.campMode = "synthetic";
      document.getElementById("camp-mode").value = "synthetic";
      if (document.getElementById("camp-ruleset").querySelector('option[value="multicloud-v1"]')) {
        document.getElementById("camp-ruleset").value = "multicloud-v1";
      }
      root.querySelectorAll(".camp-tech").forEach((c) => (c.checked = c.value === "T1555.AZ06"));
      root.querySelectorAll(".camp-set").forEach((c) => (c.checked = c.value !== "benign"));
    } else if (val === "full") {
      STATE.campMode = "synthetic";
      document.getElementById("camp-mode").value = "synthetic";
      root.querySelectorAll(".camp-tech").forEach((c) => (c.checked = true));
      root.querySelectorAll(".camp-set").forEach((c) => (c.checked = true));
    } else if (val === "discovery") {
      root.querySelectorAll(".camp-tech").forEach((c) => (c.checked = ["T1087.004", "T1526", "T1580", "T1580.GCP01", "T1580.AZ01"].includes(c.value)));
    }
    document.getElementById("camp-live-warn").classList.toggle("hidden", document.getElementById("camp-mode").value === "synthetic");
  };

  document.getElementById("btn-launch-camp").onclick = async () => {
    const modeVal = document.getElementById("camp-mode").value;
    const isSynthetic = modeVal === "synthetic";
    const checkedBoxes = Array.from(root.querySelectorAll(".camp-tech:checked"));
    const techniques = checkedBoxes.map((c) => c.value);
    const sets = Array.from(root.querySelectorAll(".camp-set:checked")).map((c) => c.value);
    if (!techniques.length || !sets.length) {
      toast("Select at least one technique and one variant set", "err");
      return;
    }
    try {
      const res = await api("/api/campaigns/run", {
        method: "POST",
        body: JSON.stringify({
          synthetic: isSynthetic,
          cloud_provider: campCloud,
          techniques,
          sets,
          repetitions: Number(document.getElementById("camp-reps").value || 1),
          ruleset: document.getElementById("camp-ruleset").value,
          force: document.getElementById("camp-force").checked,
        }),
      });
      attachJobStream(res.job_id, "camp-job-term");
    } catch (err) {
      toast(err.message, "err");
    }
  };

  document.getElementById("cl-mode").onchange = async (e) => {
    STATE.closedLoopMode = e.target.value;
    await renderCurrentView();
  };

  document.getElementById("cl-cloud").onchange = async (e) => {
    STATE.closedLoopCloud = e.target.value;
    await renderCurrentView();
  };

  document.getElementById("btn-cl-preview").onclick = async () => {
    STATE.closedLoopMode = document.getElementById("cl-mode").value;
    STATE.closedLoopCloud = document.getElementById("cl-cloud").value;
    await renderCurrentView();
    toast("Closed-loop vectors refreshed");
  };

  document.getElementById("btn-cl-run").onclick = async () => {
    const btn = document.getElementById("btn-cl-run");
    btn.disabled = true;
    try {
      const mode = document.getElementById("cl-mode").value;
      const cloud = document.getElementById("cl-cloud").value;
      STATE.closedLoopMode = mode;
      STATE.closedLoopCloud = cloud;
      const report = await api("/api/closed-loop/run", {
        method: "POST",
        body: JSON.stringify({
          mode,
          cloud_provider: cloud,
          auto_enhance: document.getElementById("cl-enhance").checked,
          include_pairwise: document.getElementById("cl-pairwise").checked,
        }),
      });
      STATE.closedLoopReport = report;
      await refreshGlobalState();
      toast(`Closed-Loop done: ${report.summary.before_rate}% -> ${report.summary.after_rate}%`);
      await renderCurrentView();
    } catch (e) {
      toast(e.message, "err");
    } finally {
      btn.disabled = false;
    }
  };

  document.getElementById("btn-cf-import").onclick = async () => {
    const txt = document.getElementById("cf-json-input").value.trim();
    const fmt = document.getElementById("cf-format").value;
    if (!txt) {
      toast("Paste recon JSON first", "err");
      return;
    }
    try {
      const endpoint = fmt === "scoutsuite" ? "/api/tools/scoutsuite/import" : "/api/tools/cloudfox/import";
      const res = await api(endpoint, {
        method: "POST",
        body: JSON.stringify({
          json_text: txt,
          apply_bindings: fmt === "cloudfox" ? document.getElementById("cf-apply-bind").checked : false,
        }),
      });
      toast(`Imported ${res.inventory.total_resources} ${fmt} resources`);
      await renderCurrentView();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  document.getElementById("btn-pacu-run").onclick = async () => {
    const msgEl = document.getElementById("pacu-status-msg");
    try {
      const res = await api("/api/tools/pacu/recon", {
        method: "POST",
        body: JSON.stringify({ module: document.getElementById("pacu-mod").value }),
      });
      msgEl.textContent = res.ok
        ? `Executed ${res.module} (exit ${res.returncode})`
        : (res.error || "Pacu not available");
      toast(res.ok ? `Pacu ${res.module} finished` : (res.error || "Pacu not installed"), res.ok ? "ok" : "warn");
    } catch (e) {
      msgEl.textContent = e.message;
      toast(e.message, "err");
    }
  };
}

function attachJobStream(jobId, targetElementId = "camp-job-term", prepareFn = null) {
  STATE.activeJobId = jobId;
  STATE.jobStatus = "running";
  STATE.jobLines = [`Attached to ${jobId}...`];
  STATE.jobProgress = { completed: 0, total: 0, succeeded: 0, detected: 0, evaded: 0, failed: 0, detection_rate: 0 };
  STATE.jobSeries = [];
  if (prepareFn) prepareFn();

  const badgeEl = document.getElementById("camp-job-badge");
  if (badgeEl) {
    badgeEl.className = "badge";
    badgeEl.textContent = "RUNNING";
  }
  const dotEl = document.getElementById("camp-live-dot");
  if (dotEl) dotEl.className = "dot live-pulse";

  const renderTerm = () => {
    const el = document.getElementById(targetElementId);
    if (el) {
      el.textContent = STATE.jobLines.join("\n");
      el.scrollTop = el.scrollHeight;
    }
  };
  const renderLiveChart = () => {
    const cnt = document.getElementById("camp-live-counters");
    if (cnt && STATE.jobProgress) {
      const p = STATE.jobProgress;
      cnt.textContent = `${p.completed || 0} / ${p.total || 0} trials · ${p.detected || 0} detected · ${p.evaded || 0} evaded (${p.detection_rate ?? 0}%)`;
    }
    const chart = document.getElementById("camp-live-chart");
    if (chart) chart.innerHTML = renderLiveCampaignSvg(STATE.jobProgress, STATE.jobSeries);
  };
  renderTerm();
  renderLiveChart();

  const es = new EventSource(withTokenQuery(`/api/jobs/${jobId}/stream`));
  es.onmessage = async (event) => {
    const msg = JSON.parse(event.data);
    if (msg.line) {
      STATE.jobLines.push(msg.line);
      renderTerm();
    }
    if (msg.progress) {
      STATE.jobProgress = msg.progress;
    }
    if (Array.isArray(msg.series)) {
      STATE.jobSeries = msg.series;
    } else if (msg.point) {
      STATE.jobSeries.push(msg.point);
    }
    if (msg.progress || msg.point || msg.series) {
      renderLiveChart();
    }
    if (msg.done) {
      es.close();
      STATE.jobStatus = msg.status || "done";
      if (msg.result && msg.result.run_id) STATE.lastRunId = msg.result.run_id;
      const badge = document.getElementById("camp-job-badge");
      if (badge) {
        badge.className = `badge ${msg.status === "completed" ? "ok" : "err"}`;
        badge.textContent = String(STATE.jobStatus).toUpperCase();
      }
      const d = document.getElementById("camp-live-dot");
      if (d) d.className = `dot ${msg.status === "completed" ? "" : "err"}`;
      await refreshGlobalState();
      if (msg.status === "completed") toast("Campaign finished — Outcome Report ready");
      else if (msg.error) toast(msg.error, "err");
    }
  };
  es.onerror = () => es.close();
}

/* ------------------------------------------------------------------ */
/* 7. Live Security Proxy                                             */
/* ------------------------------------------------------------------ */

async function renderProxy(root) {
  const qs = new URLSearchParams({
    search: STATE.proxySearch || "",
    traffic_kind: STATE.proxyKind || "",
    cloud_provider: STATE.proxyCloud && STATE.proxyCloud !== "all" ? STATE.proxyCloud : "",
    alerts_only: STATE.proxyAlertsOnly ? "true" : "false",
    limit: "100",
  });
  const profQs = STATE.proxyCloud && STATE.proxyCloud !== "all" ? `?cloud_provider=${encodeURIComponent(STATE.proxyCloud)}` : "";
  const [st, evData, profData] = await Promise.all([
    api("/api/proxy/status"),
    api(`/api/proxy/events?${qs.toString()}`),
    api(`/api/dynamic/profiles${profQs}`),
  ]);
  STATE.proxyData = evData;
  STATE.proxyProfiles = profData.profiles || [];
  const cfg = st.config || STATE.app.proxy || {};
  const stats = st.stats || {};
  const rulesets = (STATE.app.db?.rulesets || []).map((r) => r.ruleset_version);
  if (!rulesets.includes("enhanced-v1")) rulesets.push("enhanced-v1");
  if (!rulesets.includes("multicloud-v1")) rulesets.push("multicloud-v1");
  const events = evData.events || [];
  const profiles = STATE.proxyProfiles;

  const actionBadge = (act) => {
    if (act === "blocked") return `<span class="badge err">blocked</span>`;
    if (act === "alerted") return `<span class="badge warn">alerted</span>`;
    return `<span class="badge ok">allowed</span>`;
  };

  const eventRowHtml = (ev, idx) => {
    const matched = [
      ...(ev.matched_static || []).map((m) => `static:${m.native_id || m.title}`),
      ...(ev.matched_dynamic || []).map((m) => `${m.rule_id}`),
    ];
    const hasDet = matched.length > 0 || ev.action_taken === "alerted" || ev.action_taken === "blocked";
    return `
      <tr class="clickable" data-pe-idx="${idx}">
        <td class="mono small-text">${esc((ev.timestamp || "").replace("T", " ").slice(0, 19))}</td>
        <td><span class="badge">${esc((ev.cloud_provider || "unknown").toUpperCase())}</span> <span class="badge">${esc(ev.traffic_kind)}</span></td>
        <td>${actionBadge(ev.action_taken)}</td>
        <td class="mono">${Number(ev.risk_score || 0).toFixed(1)}</td>
        <td class="mono small-text"><strong>${esc(ev.method)}</strong> ${esc(ev.target_host || "")}${esc(ev.path || "/")}</td>
        <td class="mono small-text">${esc(ev.service || "-")}.${esc(ev.operation || "-")}</td>
        <td class="mono small-text">${esc(ev.principal || "-")}</td>
        <td>${matched.length ? `<span class="badge err">${esc(matched.join(", "))}</span>` : `<span class="badge">clean</span>`}</td>
        <td>${hasDet ? `<button type="button" class="btn btn-primary btn-sm" data-atk-proxy="${esc(ev.proxy_event_id)}">Attack Detection</button>` : `<span class="muted-text small-text">-</span>`}</td>
      </tr>
    `;
  };

  const profileRows = profiles
    .map(
      (p, idx) => `
      <tr class="clickable" data-prof-idx="${idx}">
        <td class="mono"><span class="badge">${esc((p.cloud_provider || "aws").toUpperCase())}</span> <strong>${esc(p.principal)}</strong></td>
        <td class="mono">${p.request_count} ${p.cold_start_complete ? "" : '<span class="badge warn">cold</span>'}</td>
        <td class="mono small-text">${esc((p.known_user_agents || []).join(", ") || "-")}</td>
        <td class="mono small-text">${esc((p.known_regions || []).join(", ") || "-")}</td>
        <td class="mono small-text">${esc((p.known_services || []).join(", ") || "-")}</td>
        <td class="mono small-text">${esc((p.last_seen || "").slice(0, 19))}</td>
      </tr>
    `
    )
    .join("");

  root.innerHTML = `
      <div class="grid grid-4" style="margin-bottom:14px">
      <div class="kpi">
        <div class="kpi-label">Intercepted</div>
        <div class="kpi-value mono" id="proxy-kpi-total">${stats.total_events || 0}</div>
        <div class="kpi-foot mono">${stats.aws_events || 0} AWS · ${stats.gcp_events || 0} GCP · ${stats.azure_events || 0} AZ · ${stats.app_events || 0} Web</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Alerted</div>
        <div class="kpi-value mono" id="proxy-kpi-alerted">${stats.alerted_events || 0}</div>
        <div class="kpi-foot mono">${esc(cfg.mode || "observe")}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Blocked (403)</div>
        <div class="kpi-value mono" id="proxy-kpi-blocked">${stats.blocked_events || 0}</div>
        <div class="kpi-foot mono">Risk >= ${esc(cfg.block_risk_threshold ?? 70)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Principals</div>
        <div class="kpi-value mono">${profiles.length}</div>
        <div class="kpi-foot">${cfg.learn_baseline ? "Learning on" : "Paused"}</div>
      </div>
    </div>

    <div class="grid grid-2" style="margin-bottom:14px">
      <div class="card">
        <div class="card-header" style="margin-bottom:8px">
          <div class="row-flex">
            <span class="dot ${st.running ? "live-pulse" : "muted"}"></span>
            <h3 class="card-title">Real-Time Proxy Risk &amp; Alert Stream</h3>
          </div>
          <div class="legend-row">
            <span><span class="legend-dot" style="background:var(--ok)"></span>Allowed</span>
            <span><span class="legend-dot" style="background:#9a6700"></span>Alerted</span>
            <span><span class="legend-dot" style="background:#cf222e"></span>Blocked</span>
          </div>
        </div>
        <div id="proxy-live-chart">${renderLiveProxyTimelineSvg(events, cfg.block_risk_threshold ?? 70)}</div>
      </div>

      <div class="card">
        <div class="card-header" style="margin-bottom:8px">
          <div>
            <h3 class="card-title">Captured Traffic &amp; Detections by Cloud</h3>
            <div class="card-sub">Live breakdown of observed vs flagged traffic across cloud APIs &amp; HTTP apps</div>
          </div>
        </div>
        <div id="proxy-cloud-chart">${renderCloudDecisionChartSvg(events)}</div>
      </div>
    </div>

    <div class="card" style="margin-bottom:14px">
      <div class="card-header" style="margin-bottom:10px">
        <div class="row-flex">
          <h3 class="card-title">Proxy Capture &amp; Attack Controls</h3>
          <span class="badge ${st.running ? "ok" : ""}">${st.running ? `LIVE ${esc(st.listen_url)}` : "STOPPED"}</span>
        </div>
        <div class="row-flex">
          ${st.running
      ? `<button type="button" class="btn btn-danger btn-sm" id="btn-proxy-stop">Stop</button>`
      : `<button type="button" class="btn btn-primary btn-sm" id="btn-proxy-start">Start Proxy</button>`
    }
          <div style="width:165px">
            <select id="proxy-sim-scenario">
              <option value="mixed" ${STATE.proxySimScenario === "mixed" ? "selected" : ""}>Mixed Burst (AWS)</option>
              <option value="multicloud_mixed" ${STATE.proxySimScenario === "multicloud_mixed" ? "selected" : ""}>Multi-Cloud Mixed</option>
              <option value="baseline" ${STATE.proxySimScenario === "baseline" ? "selected" : ""}>Clean Only</option>
              <option value="aws_attack" ${STATE.proxySimScenario === "aws_attack" ? "selected" : ""}>AWS Attack</option>
              <option value="gcp_attack" ${STATE.proxySimScenario === "gcp_attack" ? "selected" : ""}>GCP Attack</option>
              <option value="azure_attack" ${STATE.proxySimScenario === "azure_attack" ? "selected" : ""}>Azure Attack</option>
              <option value="webapp_attack" ${STATE.proxySimScenario === "webapp_attack" ? "selected" : ""}>Web Probes</option>
            </select>
          </div>
          <button type="button" class="btn btn-secondary btn-sm" id="btn-proxy-sim">Capture Sample Burst</button>
          <button type="button" class="btn btn-primary btn-sm" id="btn-px-attack-latest">Attack Latest Detection</button>
          <button type="button" class="btn btn-ghost btn-sm" id="btn-proxy-clear">Clear</button>
        </div>
      </div>

      <div class="grid grid-4" style="gap:10px;margin-bottom:10px;padding:10px;background:var(--bg-subtle);border:1px solid var(--border-light);border-radius:var(--radius)">
        <div class="field">
          <label>Capture Probe Target</label>
          <select id="px-probe-preset">
            <option value="aws|s3|GetObject|/|curl/8.4.0">AWS S3 GetObject (curl)</option>
            <option value="aws|iam|ListUsers|/|aws-cli/2.17.0">AWS IAM ListUsers</option>
            <option value="aws|iam|CreateAccessKey|/|Terraform/1.9">AWS IAM CreateAccessKey</option>
            <option value="gcp|storage.googleapis.com|storage.objects.get|/storage/v1/b/canary/o/canary.txt|curl/8.4.0">GCP Storage objects.get</option>
            <option value="gcp|secretmanager.googleapis.com|AccessSecretVersion|/v1/projects/lab/secrets/dummy/versions/latest:access|python-requests/2.31">GCP SecretManager Access</option>
            <option value="azure|Microsoft.KeyVault|SecretGet|/secrets/lab-secret?api-version=7.4|AZURECLI/2.64">Azure KeyVault SecretGet</option>
            <option value="unknown|http_app|GET /.env|/.env|curl/8.4.0">Web App Sensitive Path (/.env)</option>
            <option value="unknown|http_app|GET /api/files|/api/files?name=../../etc/passwd|python-requests/2.31">Web App Traversal Probe</option>
          </select>
        </div>
        <div class="field">
          <label>Operation / Path</label>
          <input id="px-probe-op" value="GetObject" />
        </div>
        <div class="field">
          <label>Client User-Agent</label>
          <input id="px-probe-ua" value="curl/8.4.0" />
        </div>
        <div class="field" style="justify-content:flex-end">
          <button type="button" class="btn btn-primary" id="btn-px-send-probe">Capture &amp; Detect Probe</button>
        </div>
      </div>

      <details class="fold" ${events.length === 0 ? "open" : ""}>
        <summary>How to Route Live Traffic Through This Proxy (GCP / AWS / Windows / Web Apps)</summary>
        <div class="form-grid" style="margin-top:8px">
          <div class="small-text">
            1. Click <strong>Start Proxy</strong> above (runs on <code>${esc(st.listen_url || "http://127.0.0.1:8888")}</code>).
            2. Or click <strong>Send Sample</strong> right now to inspect multi-cloud HTTP probes without configuring external clients.
            3. For real SDK/CLI HTTP traffic, set proxy environment variables (PowerShell or Cloud Shell) or point your tool/app to <code>${esc(st.listen_url || "http://127.0.0.1:8888")}</code>:
          </div>
          <div class="grid grid-2">
            <div>
              <div class="space-between" style="margin-bottom:4px">
                <span class="small-text"><strong>Windows PowerShell (forward HTTPS/HTTP proxy)</strong></span>
                <button type="button" class="btn btn-secondary btn-sm" data-copy="$env:HTTP_PROXY=&quot;${esc(st.listen_url || "http://127.0.0.1:8888")}&quot;; $env:HTTPS_PROXY=&quot;${esc(st.listen_url || "http://127.0.0.1:8888")}&quot;">Copy</button>
              </div>
              <pre class="terminal" style="margin:0">$env:HTTP_PROXY="${esc(st.listen_url || "http://127.0.0.1:8888")}"
$env:HTTPS_PROXY="${esc(st.listen_url || "http://127.0.0.1:8888")}"
curl.exe -x "${esc(st.listen_url || "http://127.0.0.1:8888")}" "http://127.0.0.1:8888/health"</pre>
            </div>
            <div>
              <div class="space-between" style="margin-bottom:4px">
                <span class="small-text"><strong>GCP / AWS CLI / WebApp Reverse Inspection</strong></span>
                <button type="button" class="btn btn-secondary btn-sm" data-copy="aws iam list-users --endpoint-url ${esc(st.listen_url || "http://127.0.0.1:8888")}">Copy AWS</button>
              </div>
              <pre class="terminal" style="margin:0"># AWS CLI L7 reverse endpoint:
aws iam list-users --endpoint-url ${esc(st.listen_url || "http://127.0.0.1:8888")}
# HTTP reverse proxy to a local app (set Upstream URL above):
curl "${esc(st.listen_url || "http://127.0.0.1:8888")}/admin/.env"
# Note: HTTPS CONNECT without TLS MITM logs destination metadata; use Upstream/HTTP or Test Sample for full L7 paths.</pre>
            </div>
          </div>
        </div>
      </details>

      <details class="fold" style="margin-top:8px">
        <summary>Settings · ${esc(cfg.mode || "observe")} · ${esc(cfg.ruleset_version || "enhanced-v1")} · port ${esc(cfg.port || 8888)}</summary>
        <div class="grid grid-3" style="gap:12px;margin-top:8px">
          <div class="field">
            <label>Host</label>
            ${comboHtml("px-host", cfg.host || "127.0.0.1", ["127.0.0.1", "::1"])}
          </div>
          <div class="field">
            <label>Port</label>
            ${comboHtml("px-port", cfg.port || 8888, ["8888", "8080", "9000", "3128"], { type: "number" })}
          </div>
          <div class="field">
            <label>Mode</label>
            <select id="px-mode">
              <option value="observe" ${(cfg.mode || "observe") === "observe" ? "selected" : ""}>Observe &amp; Alert</option>
              <option value="block" ${cfg.mode === "block" ? "selected" : ""}>Block (HTTP 403)</option>
            </select>
          </div>
          <div class="field">
            <label>Ruleset</label>
            <select id="px-ruleset">
              ${rulesets.map((rs) => `<option value="${esc(rs)}" ${(cfg.ruleset_version || "enhanced-v1") === rs ? "selected" : ""}>${esc(rs)}</option>`).join("")}
            </select>
          </div>
          <div class="field">
            <label>Block Threshold</label>
            ${comboHtml("px-threshold", cfg.block_risk_threshold ?? 70, [
      { value: "45", hint: "Strict (45)" },
      { value: "70", hint: "Default (70)" },
      { value: "85", hint: "Critical (85)" },
    ], { type: "number" })}
          </div>
          <div class="field">
            <label>Upstream App URL</label>
            ${comboHtml("px-upstream", cfg.upstream_url || "", [
      { value: "", label: "(Local Echo)", hint: "Demo" },
      { value: "http://127.0.0.1:8000", hint: "Local App" },
      { value: "https://iam.amazonaws.com", hint: "AWS IAM" },
    ])}
          </div>
        </div>
        <div class="space-between" style="margin-top:12px">
          <label class="check-pill"><input type="checkbox" id="px-learn" ${cfg.learn_baseline !== false ? "checked" : ""} /> Learn baselines</label>
          <button type="button" class="btn btn-primary btn-sm" id="btn-proxy-save">Save</button>
        </div>
      </details>
    </div>

    <div class="card">
      <div class="space-between" style="margin-bottom:14px">
        <div class="subtabs" style="margin-bottom:0;border:none">
          <button type="button" class="subtab ${STATE.proxyTab === "traffic" ? "active" : ""}" data-ptab="traffic">Traffic (${events.length})</button>
          <button type="button" class="subtab ${STATE.proxyTab === "baselines" ? "active" : ""}" data-ptab="baselines">Baselines (${profiles.length})</button>
          <button type="button" class="subtab ${STATE.proxyTab === "setup" ? "active" : ""}" data-ptab="setup">Setup</button>
        </div>
        ${STATE.proxyTab === "traffic"
      ? `
          <div class="row-flex">
            <div style="width:115px">
              <select id="px-filter-cloud">
                <option value="all" ${(STATE.proxyCloud || "all") === "all" ? "selected" : ""}>All Clouds</option>
                <option value="aws" ${STATE.proxyCloud === "aws" ? "selected" : ""}>AWS</option>
                <option value="gcp" ${STATE.proxyCloud === "gcp" ? "selected" : ""}>GCP</option>
                <option value="azure" ${STATE.proxyCloud === "azure" ? "selected" : ""}>Azure</option>
              </select>
            </div>
            <div style="width:140px">
              <select id="px-filter-kind">
                <option value="">All Traffic</option>
                <option value="aws_api" ${STATE.proxyKind === "aws_api" ? "selected" : ""}>AWS API</option>
                <option value="gcp_api" ${STATE.proxyKind === "gcp_api" ? "selected" : ""}>GCP API</option>
                <option value="azure_api" ${STATE.proxyKind === "azure_api" ? "selected" : ""}>Azure API</option>
                <option value="http_app" ${STATE.proxyKind === "http_app" ? "selected" : ""}>Cloud Web App</option>
                <option value="connect_tunnel" ${STATE.proxyKind === "connect_tunnel" ? "selected" : ""}>HTTPS Tunnel</option>
              </select>
            </div>
            <div style="width:200px">
              ${comboHtml("px-filter-search", STATE.proxySearch, ["ListUsers", "CreateAccessKey", "GetObject", ".env", "etc/passwd", "curl"], { placeholder: "Search path, user, IP..." })}
            </div>
            <label class="check-pill"><input type="checkbox" id="px-filter-alerts" ${STATE.proxyAlertsOnly ? "checked" : ""} /> Alerts only</label>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-px-apply">Apply</button>
            <button type="button" class="btn btn-primary btn-sm" id="btn-px-closed-loop">Test Alerts -> Variants</button>
          </div>
        `
      : ""
    }
      </div>

      ${STATE.proxyTab === "traffic"
      ? `
        <div class="table-wrap table-wrap-full">
          <table>
            <thead><tr><th>Time</th><th>Type</th><th>Action</th><th>Risk</th><th>Target</th><th>Service / Operation</th><th>Principal</th><th>Detections</th><th>Stress Test</th></tr></thead>
            <tbody id="proxy-events-tbody">${events.map(eventRowHtml).join("") || `<tr><td colspan="9" class="muted-text">No intercepted requests yet. Start Proxy and either click Capture &amp; Detect Probe / Capture Sample Burst or route CLI traffic to ${esc(st.listen_url || "http://127.0.0.1:8888")}.</td></tr>`}</tbody>
          </table>
        </div>
      `
      : STATE.proxyTab === "baselines"
        ? `
        <div class="table-wrap table-wrap-full">
          <table>
            <thead><tr><th>Principal</th><th>Clean Reqs</th><th>Known User-Agents</th><th>Known Regions</th><th>Known Services</th><th>Last Seen</th></tr></thead>
            <tbody>${profileRows || `<tr><td colspan="6" class="muted-text">No baselines learned yet.</td></tr>`}</tbody>
          </table>
        </div>
      `
        : `
        <div class="form-grid">
          <div class="field">
            <label>1. Windows PowerShell Forward Proxy (curl / Terraform / gcloud / Python)</label>
            <pre class="terminal">$env:HTTP_PROXY="${esc(st.listen_url || "http://127.0.0.1:8888")}"
$env:HTTPS_PROXY="${esc(st.listen_url || "http://127.0.0.1:8888")}"
# For gcloud CLI:
gcloud config set proxy/type http
gcloud config set proxy/address 127.0.0.1
gcloud config set proxy/port ${esc(cfg.port || 8888)}</pre>
          </div>
          <div class="field">
            <label>2. AWS CLI &amp; Python boto3 SDK (Full HTTP L7 Header + Action Inspection)</label>
            <pre class="terminal">aws iam list-users --endpoint-url ${esc(st.listen_url || "http://127.0.0.1:8888")}

# Python boto3:
import boto3
iam = boto3.client("iam", endpoint_url="${esc(st.listen_url || "http://127.0.0.1:8888")}")
iam.list_users()</pre>
          </div>
          <div class="field">
            <label>3. Reverse Proxy for Web Apps / Simulated Cloud HTTP Probes</label>
            <pre class="terminal"># Set Upstream App URL in Settings above (e.g. http://127.0.0.1:8000), then point browser/curl to:
curl "${esc(st.listen_url || "http://127.0.0.1:8888")}/.env"</pre>
          </div>
        </div>
      `
    }
    </div>
  `;

  root.querySelectorAll("[data-ptab]").forEach((b) => {
    b.onclick = () => {
      STATE.proxyTab = b.dataset.ptab;
      renderCurrentView();
    };
  });

  const saveProxyForm = async () => {
    await api("/api/proxy/config", {
      method: "PUT",
      body: JSON.stringify({
        host: document.getElementById("px-host").value.trim() || "127.0.0.1",
        port: Number(document.getElementById("px-port").value || 8888),
        mode: document.getElementById("px-mode").value,
        ruleset_version: document.getElementById("px-ruleset").value,
        block_risk_threshold: Number(document.getElementById("px-threshold").value || 70),
        upstream_url: document.getElementById("px-upstream").value.trim(),
        learn_baseline: document.getElementById("px-learn").checked,
      }),
    });
  };

  const startBtn = document.getElementById("btn-proxy-start");
  if (startBtn) {
    startBtn.onclick = async () => {
      try {
        await saveProxyForm();
        await api("/api/proxy/start", { method: "POST", body: JSON.stringify({}) });
        await refreshGlobalState();
        toast("Live Proxy started");
        await renderCurrentView();
      } catch (e) {
        toast(e.message, "err");
      }
    };
  }

  const stopBtn = document.getElementById("btn-proxy-stop");
  if (stopBtn) {
    stopBtn.onclick = async () => {
      await api("/api/proxy/stop", { method: "POST", body: JSON.stringify({}) });
      closeProxyStream();
      await refreshGlobalState();
      toast("Live Proxy stopped");
      await renderCurrentView();
    };
  }

  document.getElementById("btn-proxy-save").onclick = async () => {
    try {
      await saveProxyForm();
      await refreshGlobalState();
      toast("Proxy settings saved");
      await renderCurrentView();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  document.getElementById("proxy-sim-scenario").onchange = (e) => {
    STATE.proxySimScenario = e.target.value;
  };

  document.getElementById("btn-proxy-sim").onclick = async () => {
    try {
      await saveProxyForm();
      const scen = document.getElementById("proxy-sim-scenario").value;
      const res = await api("/api/proxy/simulate", { method: "POST", body: JSON.stringify({ scenario: scen }) });
      await refreshGlobalState();
      toast(`Sent ${res.sent_count} requests (${scen})`);
      await renderCurrentView();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  document.getElementById("btn-proxy-clear").onclick = async () => {
    await api("/api/proxy/clear", { method: "POST", body: JSON.stringify({}) });
    await refreshGlobalState();
    toast("Proxy log cleared");
    await renderCurrentView();
  };

  const runAttackOnDetection = async (proxyEventId, autoHarden = false) => {
    try {
      const resAtk = await api("/api/proxy/attack-detection", {
        method: "POST",
        body: JSON.stringify({ proxy_event_id: proxyEventId || "", auto_harden: autoHarden, record_traffic: true }),
      });
      await refreshGlobalState();
      const s = resAtk.summary || {};
      const src = resAtk.source_event || {};
      const probeRows = (resAtk.probes || []).map((p) => `
        <tr>
          <td class="small-text"><strong>${esc(p.probe_label)}</strong></td>
          <td class="mono small-text">${esc(p.operation || p.target)}</td>
          <td class="mono small-text">${esc(p.user_agent)}</td>
          <td class="mono">${Number(p.risk_score || 0).toFixed(0)}</td>
          <td>${p.bypassed ? `<span class="badge err">EVADED</span>` : `<span class="badge ok">${esc(p.action_taken || "CAUGHT")}</span>`}</td>
          <td class="small-text">${p.matched_rules?.length ? esc(p.matched_rules.join(", ")) : "-"}</td>
        </tr>
      `).join("");
      const chartItems = [
        { label: "Caught / Blocked", ratio: s.total_attacks ? s.caught / s.total_attacks : 0, color: "var(--ok)", meta: `${s.caught}/${s.total_attacks}` },
        { label: "Evaded / Bypassed", ratio: s.total_attacks ? s.evaded / s.total_attacks : 0, color: "#cf222e", meta: `${s.evaded}/${s.total_attacks}` },
      ];
      if (autoHarden) {
        chartItems.push({ label: "After Hardening", ratio: s.total_attacks ? s.after_caught / s.total_attacks : 0, color: "#1f2328", meta: `${s.after_caught}/${s.total_attacks}` });
      }
      openDrawer(
        "ATTACK PROXY DETECTION",
        `${String(src.cloud_provider || "web").toUpperCase()} · ${src.service}.${src.operation}`,
        `
          <div class="form-grid">
            <div class="grid grid-4">
              <div class="kpi"><div class="kpi-label">Attacks Fired</div><div class="kpi-value mono">${s.total_attacks || 0}</div></div>
              <div class="kpi"><div class="kpi-label">Caught</div><div class="kpi-value mono">${s.caught || 0}</div></div>
              <div class="kpi"><div class="kpi-label">Bypassed</div><div class="kpi-value mono">${s.evaded || 0}</div></div>
              <div class="kpi"><div class="kpi-label">Evasion Rate</div><div class="kpi-value mono">${s.evasion_rate ?? 0}%</div></div>
            </div>
            <div class="card" style="padding:12px">
              ${renderBarChartSvg(chartItems, { valueLabel: "Bypass Stress Test" })}
            </div>
            <div class="row-flex">
              ${s.evaded > 0 && ["aws", "gcp", "azure"].includes(src.cloud_provider)
                ? `<button type="button" class="btn btn-primary btn-sm" id="btn-atk-harden">Harden Rule Against Evasions (enhanced-v1)</button>`
                : ""
              }
              ${resAtk.suggested_technique_id && resAtk.cloud_sandbox_ready
                ? `<button type="button" class="btn btn-secondary btn-sm" id="btn-atk-run-cloud">Run ${esc(resAtk.suggested_technique_id)} Variants LIVE on ${esc(String(src.cloud_provider).toUpperCase())}</button>`
                : ""
              }
            </div>
            ${resAtk.hardened_rule ? `<div class="notice ok">Generated rule: <strong>${esc(resAtk.hardened_rule.title)}</strong> (${s.evaded} missed -> ${s.after_evaded} missed after hardening)</div><pre class="terminal" style="max-height:190px">${esc(resAtk.hardened_rule.yaml || "")}</pre>` : ""}
            <div class="table-wrap" style="max-height:310px;overflow:auto">
              <table>
                <thead><tr><th>Attack Mutation</th><th>Operation / Target</th><th>Tool</th><th>Risk</th><th>Result</th><th>Fired Rules</th></tr></thead>
                <tbody>${probeRows}</tbody>
              </table>
            </div>
          </div>
        `
      );
      const bh = document.getElementById("btn-atk-harden");
      if (bh) bh.onclick = () => runAttackOnDetection(src.proxy_event_id, true);
      const bc = document.getElementById("btn-atk-run-cloud");
      if (bc && resAtk.suggested_technique_id) {
        bc.onclick = async () => {
          const cp = src.cloud_provider;
          const job = await api("/api/campaigns/run", {
            method: "POST",
            body: JSON.stringify({
              synthetic: false,
              cloud_provider: cp,
              techniques: [resAtk.suggested_technique_id],
              sets: ["baseline", "ofat", "pairwise"],
              ruleset: cp === "aws" ? "baseline-v1" : "multicloud-v1",
            }),
          });
          closeDrawer();
          STATE.campCloud = cp;
          STATE.campMode = `live_${cp}`;
          await navigate("campaigns");
          attachJobStream(job.job_id);
        };
      }
      if (STATE.view === "proxy") await renderCurrentView();
    } catch (err) {
      toast(err.message, "err");
    }
  };

  const presetSel = document.getElementById("px-probe-preset");
  if (presetSel) {
    presetSel.onchange = (e) => {
      const parts = String(e.target.value || "").split("|");
      const opInp = document.getElementById("px-probe-op");
      const uaInp = document.getElementById("px-probe-ua");
      if (opInp && parts[2]) opInp.value = parts[2];
      if (uaInp && parts[4]) uaInp.value = parts[4];
    };
  }
  const sendProbeBtn = document.getElementById("btn-px-send-probe");
  if (sendProbeBtn) {
    sendProbeBtn.onclick = async (e) => {
      e.target.disabled = true;
      try {
        await saveProxyForm();
        const parts = String(document.getElementById("px-probe-preset").value || "").split("|");
        const opVal = document.getElementById("px-probe-op").value.trim();
        const uaVal = document.getElementById("px-probe-ua").value.trim();
        const cp = parts[0] || "aws";
        const svc = parts[1] || "iam";
        const pathVal = opVal.startsWith("/") ? opVal : (parts[3] || "/");
        const resProbe = await api("/api/proxy/probe", {
          method: "POST",
          body: JSON.stringify({
            cloud_provider: cp,
            service: svc,
            operation: opVal || parts[2] || "GetObject",
            path: pathVal,
            user_agent: uaVal || parts[4] || "curl/8.4.0",
          }),
        });
        await refreshGlobalState();
        toast(`Captured (${resProbe.action_taken} · risk ${Number(resProbe.risk_score || 0).toFixed(0)})`);
        await renderCurrentView();
      } catch (err) {
        toast(err.message, "err");
      } finally {
        e.target.disabled = false;
      }
    };
  }
  const atkLatestBtn = document.getElementById("btn-px-attack-latest");
  if (atkLatestBtn) {
    atkLatestBtn.onclick = () => runAttackOnDetection("", false);
  }

  if (STATE.proxyTab === "traffic") {
    const applyFilter = () => {
      STATE.proxyCloud = document.getElementById("px-filter-cloud").value;
      STATE.proxyKind = document.getElementById("px-filter-kind").value;
      STATE.proxySearch = document.getElementById("px-filter-search").value.trim();
      STATE.proxyAlertsOnly = document.getElementById("px-filter-alerts").checked;
      renderCurrentView();
    };
    document.getElementById("px-filter-cloud").onchange = applyFilter;
    document.getElementById("px-filter-kind").onchange = applyFilter;
    document.getElementById("px-filter-alerts").onchange = applyFilter;
    document.getElementById("btn-px-apply").onclick = applyFilter;
    document.getElementById("px-filter-search").onkeydown = (e) => {
      if (e.key === "Enter") applyFilter();
    };
    document.getElementById("btn-px-closed-loop").onclick = () => {
      STATE.closedLoopMode = "from_alerts";
      navigate("campaigns");
    };

    const bindProxyRows = () => {
      root.querySelectorAll("[data-atk-proxy]").forEach((btn) => {
        btn.onclick = (e) => {
          e.stopPropagation();
          runAttackOnDetection(btn.dataset.atkProxy, false);
        };
      });
      root.querySelectorAll("[data-pe-idx]").forEach((tr) => {
        tr.onclick = () => {
          const ev = events[Number(tr.dataset.peIdx)];
          if (!ev) return;
          const matched = (ev.matched_static?.length || ev.matched_dynamic?.length);
          openDrawer(
            "PROXY EVENT",
            `${ev.service}.${ev.operation}`,
            `<div class="form-grid">
              ${matched ? `<div class="row-flex"><button type="button" class="btn btn-primary btn-sm" id="btn-drawer-atk-det">Attack This Detection (Evasion Probes)</button></div>` : ""}
              <pre class="terminal">${esc(JSON.stringify(ev, null, 2))}</pre>
            </div>`
          );
          const b = document.getElementById("btn-drawer-atk-det");
          if (b) b.onclick = () => runAttackOnDetection(ev.proxy_event_id, false);
        };
      });
    };
    bindProxyRows();
  } else if (STATE.proxyTab === "baselines") {
    root.querySelectorAll("[data-prof-idx]").forEach((tr) => {
      tr.onclick = () => {
        const p = profiles[Number(tr.dataset.profIdx)];
        if (p) openDrawer("PRINCIPAL BASELINE", p.principal, `<pre class="terminal">${esc(JSON.stringify(p, null, 2))}</pre>`);
      };
    });
  }

  // Subscribe to SSE live traffic when proxy is running and traffic tab is visible
  closeProxyStream();
  if (st.running && STATE.proxyTab === "traffic") {
    const es = new EventSource(withTokenQuery("/api/proxy/stream"));
    STATE.proxyEventSource = es;
    es.onmessage = (msgEv) => {
      try {
        const payload = JSON.parse(msgEv.data);
        if (payload.type === "event" && payload.event && STATE.view === "proxy") {
          const ev = payload.event;
          events.unshift(ev);
          const tbody = document.getElementById("proxy-events-tbody");
          if (tbody) {
            tbody.innerHTML = events.slice(0, 100).map(eventRowHtml).join("");
            tbody.querySelectorAll("[data-atk-proxy]").forEach((btn) => {
              btn.onclick = (e) => {
                e.stopPropagation();
                runAttackOnDetection(btn.dataset.atkProxy, false);
              };
            });
            tbody.querySelectorAll("[data-pe-idx]").forEach((tr) => {
              tr.onclick = () => {
                const row = events[Number(tr.dataset.peIdx)];
                if (row) openDrawer("PROXY EVENT", `${row.service}.${row.operation}`, `<pre class="terminal">${esc(JSON.stringify(row, null, 2))}</pre>`);
              };
            });
          }
          const chartEl = document.getElementById("proxy-live-chart");
          if (chartEl) chartEl.innerHTML = renderLiveProxyTimelineSvg(events, cfg.block_risk_threshold ?? 70);
          const cChartEl = document.getElementById("proxy-cloud-chart");
          if (cChartEl) cChartEl.innerHTML = renderCloudDecisionChartSvg(events);
          const kpiTotal = document.getElementById("proxy-kpi-total");
          if (kpiTotal) kpiTotal.textContent = String(Number(kpiTotal.textContent || 0) + 1);
          if (ev.action_taken === "alerted") {
            const ka = document.getElementById("proxy-kpi-alerted");
            if (ka) ka.textContent = String(Number(ka.textContent || 0) + 1);
          } else if (ev.action_taken === "blocked") {
            const kb = document.getElementById("proxy-kpi-blocked");
            if (kb) kb.textContent = String(Number(kb.textContent || 0) + 1);
          }
        }
      } catch (_err) { }
    };
    es.onerror = () => es.close();
  }
}

/* ------------------------------------------------------------------ */
/* 8. Rules, Adaptive Enhancer, Dynamic Rules & Thresholds            */
/* ------------------------------------------------------------------ */

async function renderRules(root) {
  STATE.rulesData = await api("/api/rules");
  const th = STATE.app.thresholds || {};
  const allRules = STATE.rulesData.rules || [];
  const rulesets = STATE.rulesData.rulesets || [];

  if (STATE.rulesTab === "audit") {
    STATE.auditData = await api(`/api/rules/audit?ruleset=${encodeURIComponent(STATE.auditRuleset || "baseline-v1")}`);
  } else if (STATE.rulesTab === "dynamic") {
    const [dr, da] = await Promise.all([api("/api/dynamic/rules"), api("/api/dynamic/alerts?limit=60")]);
    STATE.dynamicRulesData = dr;
    STATE.dynamicAlertsData = da;
  }

  const filteredRules = allRules.filter(
    (r) =>
      (!STATE.ruleFilterCloud || STATE.ruleFilterCloud === "all" || (r.cloud_provider || "aws").toLowerCase() === STATE.ruleFilterCloud) &&
      (!STATE.ruleFilterSet || r.ruleset_version === STATE.ruleFilterSet) &&
      (!STATE.ruleFilterLevel || (r.level || "").toLowerCase() === STATE.ruleFilterLevel)
  );

  const ruleRows = filteredRules
    .map(
      (r) => `
      <tr class="clickable" data-inspect-rule="${esc(r.rule_id)}">
        <td class="mono"><span class="badge">${esc((r.cloud_provider || "aws").toUpperCase())}</span> ${esc(r.ruleset_version)}</td>
        <td class="mono">${esc(r.technique_id || "-")}</td>
        <td>${esc(r.title)}</td>
        <td><span class="badge">${esc(r.level || "-")}</span></td>
        <td class="mono small-text">${esc(r.loader)}</td>
        <td>
          <div class="row-flex">
            <button type="button" class="btn btn-primary btn-sm" data-test-rule="${esc(r.rule_id)}">Test Rule</button>
            ${r.ruleset_version === "custom-v1" ? `<button type="button" class="btn btn-danger btn-sm" data-del-rule="${esc(r.path || r.native_id)}">Delete</button>` : ""}
          </div>
        </td>
      </tr>
    `
    )
    .join("");

  const presetRegions = [
    "eu-west-1",
    "us-east-1",
    "us-west-2",
    "eu-central-1",
    "ap-south-1",
    "us-central1",
    "europe-west1",
    "asia-south1",
    "eastus",
    "westeurope",
    "centralindia",
  ];
  const currentRegions = th.allowed_regions || [];
  const extraRegions = currentRegions.filter((r) => !presetRegions.includes(r)).join(", ");

  const renderAuditTab = () => {
    const ad = STATE.auditData || { rules: [], proxy_context: {} };
    const ctx = ad.proxy_context || {};
    const healthClass = (score) => (score >= 85 ? "ok" : score >= 60 ? "warn" : "err");
    const rows = (ad.rules || [])
      .map(
        (r) => `
        <tr>
          <td class="mono">${esc(r.technique_id || "-")}</td>
          <td>${esc(r.title)}</td>
          <td><span class="badge ${healthClass(r.health_score)}">${r.health_score}/100</span></td>
          <td>${(r.weaknesses || []).length ? r.weaknesses.map((w) => `<span class="badge ${w.severity === "high" ? "err" : "warn"}" title="${esc(w.detail)}" style="margin-right:4px">${esc(w.code)}</span>`).join("") : `<span class="badge ok">hardened</span>`}</td>
          <td><button type="button" class="btn btn-secondary btn-sm" data-enhance-rule="${esc(r.rule_id)}">Enhance</button></td>
        </tr>
      `
      )
      .join("");
    return `
      <div class="grid grid-4" style="margin-bottom:16px">
        <div class="kpi"><div class="kpi-label">Audited</div><div class="kpi-value mono">${ad.total_rules || 0}</div></div>
        <div class="kpi"><div class="kpi-label">Hardcoded</div><div class="kpi-value mono">${ad.weak_rules || 0}</div></div>
        <div class="kpi"><div class="kpi-label">Health</div><div class="kpi-value mono">${ad.average_health_score || 0}</div></div>
        <div class="kpi"><div class="kpi-label">Proxy Events</div><div class="kpi-value mono">${ctx.total_proxy_events || 0}</div></div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="row-flex">
            <div style="width:170px">
              <select id="audit-ruleset">
                ${rulesets.map((rs) => `<option value="${esc(rs.ruleset_version)}" ${STATE.auditRuleset === rs.ruleset_version ? "selected" : ""}>${esc(rs.ruleset_version)}</option>`).join("")}
              </select>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-audit-refresh">Re-Audit</button>
          </div>
          <button type="button" class="btn btn-primary btn-sm" id="btn-enhance-all">Auto-Enhance All → enhanced-v1</button>
        </div>
        <div class="table-wrap" style="max-height:460px;overflow:auto">
          <table>
            <thead><tr><th>Technique</th><th>Rule Title</th><th>Health</th><th>Hardcoded / Blind-Spot Issues</th><th></th></tr></thead>
            <tbody>${rows || `<tr><td colspan="5" class="muted-text">No rules found in this ruleset.</td></tr>`}</tbody>
          </table>
        </div>
      </div>
    `;
  };

  const renderDynamicTab = () => {
    const dynRules = (STATE.dynamicRulesData && STATE.dynamicRulesData.rules) || [];
    const dynAlerts = (STATE.dynamicAlertsData && STATE.dynamicAlertsData.alerts) || [];
    const drRows = dynRules
      .map(
        (r) => `
        <tr title="${esc(r.description)}">
          <td class="mono">${esc(r.rule_id)}</td>
          <td><strong>${esc(r.name)}</strong></td>
          <td><span class="badge">${esc(r.kind)}</span></td>
          <td class="mono small-text">${r.window_seconds}s / ${r.threshold}</td>
          <td><span class="badge ${r.severity === "critical" || r.severity === "high" ? "err" : "warn"}">${esc(r.severity)}</span></td>
          <td><label class="check-pill"><input type="checkbox" data-dyn-toggle="${esc(r.rule_id)}" ${r.enabled ? "checked" : ""} /> Active</label></td>
          <td><button type="button" class="btn btn-danger btn-sm" data-dyn-del="${esc(r.rule_id)}">Delete</button></td>
        </tr>
      `
      )
      .join("");
    const alRows = dynAlerts
      .map(
        (a, idx) => `
        <tr class="clickable" data-dyn-al-idx="${idx}">
          <td class="mono small-text">${esc((a.timestamp || "").replace("T", " ").slice(0, 19))}</td>
          <td class="mono">${esc(a.rule_id)}</td>
          <td><span class="badge">${esc(a.source)}</span></td>
          <td><span class="badge ${a.action_taken === "blocked" ? "err" : "warn"}">${esc(a.action_taken)}</span></td>
          <td class="mono small-text">${esc(a.principal)}</td>
          <td class="small-text">${esc(a.summary)}</td>
        </tr>
      `
      )
      .join("");
    return `
      ${STATE.showAddDynRule
        ? `
        <div class="card" style="margin-bottom:16px">
          <div class="card-header">
            <h3 class="card-title">Add / Edit Dynamic Behavioral Rule</h3>
            <button type="button" class="btn btn-ghost btn-sm" id="btn-dyn-cancel">Cancel</button>
          </div>
          <div class="grid grid-3" style="gap:12px">
            <div class="field">
              <label>Rule Kind</label>
              <select id="dyn-kind">
                <option value="velocity">Velocity (Burst Rate)</option>
                <option value="sequence">Sequence (Attack Chain)</option>
                <option value="drift">Drift (Baseline Deviation)</option>
                <option value="app_anomaly">App Anomaly (Web Probes)</option>
              </select>
            </div>
            <div class="field">
              <label>Rule Name</label>
              ${comboHtml("dyn-name", "IAM Write Burst", ["IAM Write Burst", "Recon → PrivEsc Chain", "Tool / Region Drift", "Web App Brute Force"])}
            </div>
            <div class="field">
              <label>Severity</label>
              <select id="dyn-sev">
                <option value="medium">Medium</option>
                <option value="high" selected>High</option>
                <option value="critical">Critical</option>
                <option value="low">Low</option>
              </select>
            </div>
            <div class="field">
              <label>Window (seconds)</label>
              ${comboHtml("dyn-win", "60", ["30", "60", "120", "300", "600"], { type: "number" })}
            </div>
            <div class="field">
              <label>Threshold</label>
              ${comboHtml("dyn-thr", "3", ["2", "3", "4", "6", "10"], { type: "number" })}
            </div>
            <div class="field">
              <label>Config JSON</label>
              <input class="mono" id="dyn-cfg" value='{"services":["iam","sts"]}' />
            </div>
          </div>
          <div class="field" style="margin-top:10px">
            <label>Description</label>
            <input id="dyn-desc" placeholder="Describe what behavioral pattern this detects..." />
          </div>
          <div style="margin-top:12px"><button type="button" class="btn btn-primary btn-sm" id="btn-dyn-save">Save Dynamic Rule</button></div>
        </div>
      `
        : ""
      }

      <div class="card" style="margin-bottom:16px">
        <div class="card-header">
          <div>
            <h3 class="card-title">Dynamic Behavioral Rules</h3>
            <div class="card-sub">Detects velocity bursts, attack sequences, user-agent/region drift, and web probes beyond single static Sigma rules. Click <strong>Run Batch Dynamic Replay</strong> to evaluate all captured events.</div>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-primary btn-sm" id="btn-dyn-replay">Run Batch Dynamic Replay</button>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-dyn-toggle-add">${STATE.showAddDynRule ? "Hide Form" : "+ Add Dynamic Rule"}</button>
          </div>
        </div>
        <div class="table-wrap" style="max-height:320px;overflow:auto">
          <table>
            <thead><tr><th>Rule ID</th><th>Rule</th><th>Kind</th><th>Window/Hit</th><th>Severity</th><th>State</th><th></th></tr></thead>
            <tbody>${drRows || `<tr><td colspan="7" class="muted-text">No dynamic rules.</td></tr>`}</tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><h3 class="card-title">Dynamic Alerts (${dynAlerts.length})</h3></div>
        <div class="table-wrap" style="max-height:320px;overflow:auto">
          <table>
            <thead><tr><th>Time</th><th>Rule</th><th>Source</th><th>Action</th><th>Principal</th><th>Summary</th></tr></thead>
            <tbody>${alRows || `<tr><td colspan="6" class="muted-text">No dynamic alerts yet.</td></tr>`}</tbody>
          </table>
        </div>
      </div>
    `;
  };

  root.innerHTML = `
    <div class="subtabs">
      <button type="button" class="subtab ${STATE.rulesTab === "rules" ? "active" : ""}" data-rtab="rules">Sigma Rules (${allRules.length})</button>
      <button type="button" class="subtab ${STATE.rulesTab === "audit" ? "active" : ""}" data-rtab="audit">Audit &amp; Enhance</button>
      <button type="button" class="subtab ${STATE.rulesTab === "dynamic" ? "active" : ""}" data-rtab="dynamic">Dynamic Rules</button>
      <button type="button" class="subtab ${STATE.rulesTab === "thresholds" ? "active" : ""}" data-rtab="thresholds">Thresholds</button>
    </div>

    ${STATE.rulesTab === "rules"
      ? `
      ${STATE.showAddRule
        ? `
        <div class="card" style="margin-bottom:16px">
          <div class="card-header">
            <h3 class="card-title">New Custom Rule (custom-v1)</h3>
            <button type="button" class="btn btn-ghost btn-sm" id="btn-cancel-rule">Cancel</button>
          </div>
          <div class="form-grid">
            <div class="grid grid-2">
              <div class="field">
                <label>Template</label>
                <select id="rule-template">
                  <optgroup label="AWS CloudTrail">
                    <option value="vpc">AWS VPC Discovery (DescribeVpcs)</option>
                    <option value="secrets">AWS Secrets Enumeration (ListSecrets)</option>
                    <option value="s3_probe">AWS S3 Bucket Probe (HeadBucket)</option>
                  </optgroup>
                  <optgroup label="GCP Cloud Audit">
                    <option value="gcp_sa_key">GCP Service Account Key (CreateServiceAccountKey)</option>
                    <option value="gcp_secret">GCP Secret Manager Access (AccessSecretVersion)</option>
                  </optgroup>
                  <optgroup label="Azure Activity & Entra">
                    <option value="azure_kv">Azure Key Vault Secret (SecretGet / SecretList)</option>
                    <option value="azure_rbac">Azure RBAC Write (roleAssignments/write)</option>
                  </optgroup>
                  <option value="blank">Blank Template</option>
                </select>
              </div>
              <div class="field">
                <label>Filename</label>
                ${comboHtml("rule-fname", "custom-vpc-enum.yml", ["custom-vpc-enum.yml", "custom-secrets-enum.yml", "custom-s3-probe.yml", "custom-gcp-sa-key.yml", "custom-gcp-secret.yml", "custom-azure-keyvault.yml", "custom-azure-rbac.yml", "custom-rule.yml"])}
              </div>
            </div>
            <div class="field">
              <label>Sigma YAML</label>
              <textarea class="code-editor" id="rule-yaml" rows="11">${esc(SIGMA_TEMPLATES.vpc.yaml)}</textarea>
            </div>
            <div>
              <button type="button" class="btn btn-primary" id="btn-save-rule">Save & Replay</button>
            </div>
          </div>
        </div>
      `
        : ""
      }

      <div class="card">
        <div class="card-header">
          <div class="row-flex">
            <div class="field" style="width:120px">
              <select id="rule-filter-cloud">
                <option value="all" ${(STATE.ruleFilterCloud || "all") === "all" ? "selected" : ""}>All Clouds</option>
                <option value="aws" ${STATE.ruleFilterCloud === "aws" ? "selected" : ""}>AWS</option>
                <option value="gcp" ${STATE.ruleFilterCloud === "gcp" ? "selected" : ""}>GCP</option>
                <option value="azure" ${STATE.ruleFilterCloud === "azure" ? "selected" : ""}>Azure</option>
              </select>
            </div>
            <div class="field" style="width:170px">
              <select id="rule-filter-set">
                <option value="">All Rulesets</option>
                ${rulesets.map((rs) => `<option value="${esc(rs.ruleset_version)}" ${STATE.ruleFilterSet === rs.ruleset_version ? "selected" : ""}>${esc(rs.ruleset_version)}</option>`).join("")}
              </select>
            </div>
            <div class="field" style="width:140px">
              <select id="rule-filter-level">
                ${["", "low", "medium", "high", "critical"].map((lvl) => `<option value="${lvl}" ${STATE.ruleFilterLevel === lvl ? "selected" : ""}>${lvl || "All Levels"}</option>`).join("")}
              </select>
            </div>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-secondary btn-sm" id="btn-replay-all">Replay All</button>
            <button type="button" class="btn btn-primary btn-sm" id="btn-toggle-add-rule">${STATE.showAddRule ? "Hide Form" : "+ Add Rule"}</button>
          </div>
        </div>

        <div class="table-wrap table-wrap-full">
          <table>
            <thead><tr><th>Ruleset</th><th>Technique</th><th>Title</th><th>Level</th><th>Loader</th><th>Test / Actions</th></tr></thead>
            <tbody>${ruleRows || `<tr><td colspan="6" class="muted-text">No matching rules.</td></tr>`}</tbody>
          </table>
        </div>
      </div>
    `
      : STATE.rulesTab === "audit"
        ? renderAuditTab()
        : STATE.rulesTab === "dynamic"
          ? renderDynamicTab()
          : `
      <div class="card">
        <div class="card-header"><h3 class="card-title">Cost &amp; Detection Thresholds</h3></div>
        <div class="form-grid">
          <div class="grid grid-3">
            <div class="field">
              <label>Monthly Cloud Lab Budget (USD)</label>
              ${comboHtml("th-budget", th.budget_usd ?? 50, ["10", "25", "50", "100", "250"], { type: "number" })}
            </div>
            <div class="field">
              <label>Log Retention</label>
              <select id="th-retention">
                ${[7, 14, 30, 90, 365].map((d) => `<option value="${d}" ${(th.log_retention_days ?? 30) === d ? "selected" : ""}>${d} days</option>`).join("")}
              </select>
            </div>
            <div class="field">
              <label>Collector Timeout</label>
              <select id="th-timeout">
                ${[30, 60, 120, 180, 300].map((s) => `<option value="${s}" ${(th.collector_timeout_seconds ?? 120) === s ? "selected" : ""}>${s} seconds</option>`).join("")}
              </select>
            </div>
          </div>

          <div class="grid grid-3">
            <div class="field">
              <label>Min Detection Rate Gate</label>
              ${comboHtml("th-min-det", th.min_detection_rate ?? 0.8, [
            { value: "0.60", hint: "60%" },
            { value: "0.70", hint: "70%" },
            { value: "0.80", hint: "80%" },
            { value: "0.85", hint: "85%" },
            { value: "0.90", hint: "90%" },
            { value: "0.95", hint: "95%" },
          ], { type: "number" })}
            </div>
            <div class="field">
              <label>Max False Alarm Rate Gate</label>
              ${comboHtml("th-max-fa", th.max_false_alarm_rate ?? 0.05, [
            { value: "0.01", hint: "1%" },
            { value: "0.02", hint: "2%" },
            { value: "0.05", hint: "5%" },
            { value: "0.10", hint: "10%" },
          ], { type: "number" })}
            </div>
            <div class="field">
              <label>Ingest Latency SLA (ms)</label>
              ${comboHtml("th-lag", th.max_ingest_lag_ms ?? 300000, [
            { value: "60000", hint: "1 min" },
            { value: "120000", hint: "2 min" },
            { value: "300000", hint: "5 min" },
            { value: "600000", hint: "10 min" },
          ], { type: "number" })}
            </div>
          </div>

          <div class="field">
            <label>Allowed Regions</label>
            <div class="check-group">
              ${presetRegions.map((r) => `<label class="check-pill"><input type="checkbox" class="th-reg" value="${r}" ${currentRegions.includes(r) ? "checked" : ""} /> <span>${r}</span></label>`).join("")}
            </div>
          </div>
          <div class="field">
            <label>Additional Regions (comma-separated, optional)</label>
            <input id="th-extra-regions" value="${esc(extraRegions)}" />
          </div>

          <div class="row-flex">
            <label class="check-pill"><input type="checkbox" id="th-data" ${th.enable_data_events ? "checked" : ""} /> Enable S3 Data Events (T1530)</label>
            <label class="check-pill"><input type="checkbox" id="th-ec2" ${th.enable_instance ? "checked" : ""} /> Enable EC2 Target (T1552.005)</label>
          </div>

          <div>
            <button type="button" class="btn btn-primary" id="btn-save-thresholds">Save Thresholds</button>
          </div>
        </div>
      </div>
    `
    }
  `;

  root.querySelectorAll("[data-rtab]").forEach((b) => {
    b.onclick = () => {
      STATE.rulesTab = b.dataset.rtab;
      renderCurrentView();
    };
  });

  if (STATE.rulesTab === "rules") {
    document.getElementById("rule-filter-cloud").onchange = (e) => {
      STATE.ruleFilterCloud = e.target.value;
      renderCurrentView();
    };
    document.getElementById("rule-filter-set").onchange = (e) => {
      STATE.ruleFilterSet = e.target.value;
      renderCurrentView();
    };
    document.getElementById("rule-filter-level").onchange = (e) => {
      STATE.ruleFilterLevel = e.target.value;
      renderCurrentView();
    };
    document.getElementById("btn-toggle-add-rule").onclick = () => {
      STATE.showAddRule = !STATE.showAddRule;
      renderCurrentView();
    };
    document.getElementById("btn-replay-all").onclick = async () => {
      await api("/api/rules/replay", { method: "POST", body: JSON.stringify({}) });
      await refreshGlobalState();
      toast("Rulesets replayed");
    };

    if (STATE.showAddRule) {
      document.getElementById("btn-cancel-rule").onclick = () => {
        STATE.showAddRule = false;
        renderCurrentView();
      };
      document.getElementById("rule-template").onchange = (e) => {
        const t = SIGMA_TEMPLATES[e.target.value];
        if (!t) return;
        document.getElementById("rule-fname").value = t.filename;
        document.getElementById("rule-yaml").value = t.yaml;
      };
      document.getElementById("btn-save-rule").onclick = async () => {
        try {
          const res = await api("/api/rules/custom", {
            method: "POST",
            body: JSON.stringify({
              filename: document.getElementById("rule-fname").value.trim(),
              yaml: document.getElementById("rule-yaml").value,
            }),
          });
          STATE.showAddRule = false;
          await refreshGlobalState();
          toast(`Saved rule: ${res.rule_title}`);
          await renderCurrentView();
        } catch (err) {
          toast(err.message, "err");
        }
      };
    }

    const openRuleTesterDrawer = (r) => {
      const cp = (r.cloud_provider || "aws").toLowerCase();
      const sampleEvt = cp === "gcp"
        ? {
            cloudProvider: "gcp",
            eventSource: "secretmanager.googleapis.com",
            eventName: "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
            userAgent: "curl/8.4.0",
            protoPayload: {
              serviceName: "secretmanager.googleapis.com",
              methodName: "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
              authenticationInfo: { principalEmail: "tester@project.iam.gserviceaccount.com" },
              requestMetadata: { callerSuppliedUserAgent: "curl/8.4.0", callerIp: "203.0.113.10" },
              status: {},
            },
          }
        : cp === "azure"
          ? {
              cloudProvider: "azure",
              eventSource: "Microsoft.KeyVault",
              eventName: "SecretGet",
              operationName: { value: "SecretGet" },
              caller: "tester@contoso.onmicrosoft.com",
            }
          : {
              cloudProvider: "aws",
              eventSource: "s3.amazonaws.com",
              eventName: "GetObject",
              awsRegion: "eu-west-1",
              userAgent: "curl/8.4.0",
              requestParameters: { bucketName: "is-lab-crown-jewels" },
            };
      const bodyHtml = `
        <div class="form-grid">
          <div class="card" style="padding:12px">
            <div class="space-between" style="margin-bottom:8px">
              <strong>1. Test Rule Against Captured Logs (SQLite DB)</strong>
              <button type="button" class="btn btn-primary btn-sm" id="btn-test-rule-db">Run Against DB Events</button>
            </div>
            <div id="rule-test-db-out" class="small-text muted-text">Evaluates this rule across stored AWS/GCP/Azure events to verify real hits and misses.</div>
          </div>

          <div class="card" style="padding:12px">
            <div class="space-between" style="margin-bottom:8px">
              <strong>2. Dry-Run Custom Event JSON Playground</strong>
              <button type="button" class="btn btn-secondary btn-sm" id="btn-test-rule-event">Evaluate Event JSON</button>
            </div>
            <textarea class="code-editor" id="rule-test-event-json" rows="7">${esc(JSON.stringify(sampleEvt, null, 2))}</textarea>
            <div id="rule-test-event-out" style="margin-top:8px"></div>
          </div>

          <div class="card" style="padding:12px">
            <div class="row-flex" style="margin-bottom:8px">
              <select id="siem-target" style="max-width:220px">
                <option value="gcp_logging" ${cp === "gcp" ? "selected" : ""}>GCP Cloud Logging Filter</option>
                <option value="gcp_secops">Google SecOps (YARA-L 2.0)</option>
                <option value="azure_sentinel" ${cp === "azure" ? "selected" : ""}>Microsoft Sentinel (KQL)</option>
                <option value="aws_cloudwatch" ${cp === "aws" ? "selected" : ""}>AWS CloudWatch Insights</option>
              </select>
              <button type="button" class="btn btn-secondary btn-sm" id="btn-export-siem">Export SIEM Query</button>
            </div>
            <pre class="terminal" id="siem-export-out" style="margin:0;display:none"></pre>
          </div>

          <details class="fold" open>
            <summary>Rule YAML (${esc(r.ruleset_version)} · ${esc(r.native_id)})</summary>
            <pre class="terminal" style="margin:0">${esc(r.body)}</pre>
          </details>
        </div>
      `;
      openDrawer("SIGMA RULE & TESTER", r.title || r.native_id, bodyHtml);

      document.getElementById("btn-test-rule-db").onclick = async (evBtn) => {
        evBtn.target.disabled = true;
        const outEl = document.getElementById("rule-test-db-out");
        outEl.innerHTML = `<span class="small-text">Evaluating against SQLite events...</span>`;
        try {
          const resTest = await api("/api/rules/test", {
            method: "POST",
            body: JSON.stringify({ rule_id: r.rule_id, limit: 250 }),
          });
          const hitPct = pct(resTest.match_rate);
          const hitsHtml = (resTest.matched_events || [])
            .slice(0, 8)
            .map((m) => `<tr><td class="mono small-text">${esc(m.event_name)}</td><td class="mono small-text">${esc(m.principal)}</td><td class="mono small-text">${esc(m.user_agent)}</td></tr>`)
            .join("");
          const missHtml = (resTest.missed_events || [])
            .slice(0, 6)
            .map((m) => `<tr><td class="mono small-text">${esc(m.event_name)}</td><td class="mono small-text">${esc(m.principal)}</td><td class="mono small-text">${esc(m.user_agent)}</td></tr>`)
            .join("");
          outEl.innerHTML = `
            <div class="row-flex" style="margin-bottom:8px">
              <span class="badge ok">Matched: ${resTest.matched_count}</span>
              <span class="badge warn">Missed (${esc(cp.toUpperCase())}): ${resTest.missed_count}</span>
              <span class="badge info">Rate: ${hitPct} (${resTest.events_scanned} scanned)</span>
            </div>
            ${hitsHtml ? `<div class="small-text" style="font-weight:600;margin-bottom:4px">Matched Events:</div><div class="table-wrap" style="max-height:140px;overflow:auto;margin-bottom:8px"><table><thead><tr><th>Event</th><th>Principal</th><th>User-Agent</th></tr></thead><tbody>${hitsHtml}</tbody></table></div>` : `<div class="small-text muted-text" style="margin-bottom:6px">No matching ${esc(cp.toUpperCase())} events in DB yet — pull live audit logs or run a campaign first, or test using Playground below.</div>`}
            ${missHtml ? `<details class="fold"><summary>Sample Non-Matching ${esc(cp.toUpperCase())} Events (${resTest.missed_events.length})</summary><div class="table-wrap" style="max-height:130px;overflow:auto"><table><thead><tr><th>Event</th><th>Principal</th><th>User-Agent</th></tr></thead><tbody>${missHtml}</tbody></table></div></details>` : ""}
          `;
        } catch (err) {
          outEl.innerHTML = `<div class="notice err">${esc(err.message)}</div>`;
        } finally {
          evBtn.target.disabled = false;
        }
      };

      document.getElementById("btn-test-rule-event").onclick = async () => {
        const resBox = document.getElementById("rule-test-event-out");
        try {
          const parsedEvt = JSON.parse(document.getElementById("rule-test-event-json").value);
          const evalRes = await api("/api/rules/test", {
            method: "POST",
            body: JSON.stringify({ rule_id: r.rule_id, event_json: parsedEvt }),
          });
          resBox.innerHTML = `
            <div class="notice ${evalRes.matched ? "ok" : "warn"}" style="margin:0">
              <strong>${evalRes.matched ? "MATCH — Rule Fires!" : "MISS — Rule Did Not Fire"}</strong>
              (cloud match: ${evalRes.cloud_match})
              <pre class="terminal" style="margin-top:6px;max-height:140px">${esc(JSON.stringify(evalRes.observed_fields, null, 2))}</pre>
            </div>`;
        } catch (err) {
          resBox.innerHTML = `<div class="notice err" style="margin:0">${esc(err.message)}</div>`;
        }
      };

      const expBtn = document.getElementById("btn-export-siem");
      if (expBtn) {
        expBtn.onclick = async () => {
          try {
            const target = document.getElementById("siem-target").value;
            const out = await api("/api/siem/export", {
              method: "POST",
              body: JSON.stringify({ rule_id: r.rule_id, ruleset_version: r.ruleset_version, target }),
            });
            const el = document.getElementById("siem-export-out");
            const warnTxt = (out.warnings || []).length ? `\n\n// Warnings:\n// ${(out.warnings || []).join("\n// ")}` : "";
            el.textContent = (out.query || `// Unsupported: ${(out.unsupported_conditions || []).join(", ")}`) + warnTxt;
            el.style.display = "block";
          } catch (err) {
            toast(err.message, "err");
          }
        };
      }
    };

    root.querySelectorAll("[data-test-rule]").forEach((btn) => {
      btn.onclick = (e) => {
        e.stopPropagation();
        const r = allRules.find((x) => x.rule_id === btn.dataset.testRule);
        if (r) {
          openRuleTesterDrawer(r);
          document.getElementById("btn-test-rule-db")?.click();
        }
      };
    });

    root.querySelectorAll("[data-inspect-rule]").forEach((tr) => {
      tr.onclick = (e) => {
        if (e.target.closest("[data-del-rule]") || e.target.closest("[data-test-rule]")) return;
        const r = allRules.find((x) => x.rule_id === tr.dataset.inspectRule);
        if (r) openRuleTesterDrawer(r);
      };
    });

    root.querySelectorAll("[data-del-rule]").forEach((btn) => {
      btn.onclick = async () => {
        await api(`/api/rules/custom/${encodeURIComponent(btn.dataset.delRule.split(/[\\/]/).pop())}`, { method: "DELETE" });
        await refreshGlobalState();
        toast("Rule deleted");
        await renderCurrentView();
      };
    });
  } else if (STATE.rulesTab === "audit") {
    document.getElementById("audit-ruleset").onchange = (e) => {
      STATE.auditRuleset = e.target.value;
      renderCurrentView();
    };
    document.getElementById("btn-audit-refresh").onclick = () => renderCurrentView();
    document.getElementById("btn-enhance-all").onclick = async () => {
      try {
        const res = await api("/api/rules/enhance/all", {
          method: "POST",
          body: JSON.stringify({ source_ruleset: STATE.auditRuleset || "baseline-v1", target_ruleset: "enhanced-v1" }),
        });
        await refreshGlobalState();
        toast(`Generated ${res.rules_generated} hardened rules in enhanced-v1`);
        await renderCurrentView();
      } catch (e) {
        toast(e.message, "err");
      }
    };
    root.querySelectorAll("[data-enhance-rule]").forEach((btn) => {
      btn.onclick = async () => {
        try {
          const prev = await api("/api/rules/enhance/preview", {
            method: "POST",
            body: JSON.stringify({ rule_id: btn.dataset.enhanceRule }),
          });
          openDrawer(
            "ADAPTIVE RULE ENHANCER",
            prev.enhanced_title,
            `
              <div class="form-grid">
                <div class="notice ok">${(prev.fixes_applied || []).map((f) => `• ${esc(f)}`).join("<br/>") || "Generalized rule ready."}</div>
                <div class="small-text"><strong>Dynamic pairing:</strong> ${esc((prev.recommended_dynamic || {}).suggestion || "")}</div>
                <div class="field">
                  <label>Target Filename (saved into enhanced-v1)</label>
                  <input id="enh-fname" value="${esc(prev.filename)}" />
                </div>
                <div class="field">
                  <label>Enhanced Sigma YAML (editable)</label>
                  <textarea class="code-editor" id="enh-yaml" rows="13">${esc(prev.enhanced_yaml)}</textarea>
                </div>
                <details class="fold">
                  <summary>Original Weak Rule (${esc(prev.source_title)})</summary>
                  <pre class="terminal">${esc(prev.original_yaml)}</pre>
                </details>
                <div class="row-flex">
                  <button type="button" class="btn btn-primary" id="btn-enh-apply">Save to enhanced-v1 & Replay</button>
                </div>
              </div>
            `
          );
          document.getElementById("btn-enh-apply").onclick = async () => {
            try {
              const saved = await api("/api/rules/enhance/apply", {
                method: "POST",
                body: JSON.stringify({
                  filename: document.getElementById("enh-fname").value.trim(),
                  yaml: document.getElementById("enh-yaml").value,
                  target_ruleset: "enhanced-v1",
                  replay: true,
                }),
              });
              closeDrawer();
              await refreshGlobalState();
              toast(`Saved ${saved.rule_title} to enhanced-v1`);
              await renderCurrentView();
            } catch (err) {
              toast(err.message, "err");
            }
          };
        } catch (err) {
          toast(err.message, "err");
        }
      };
    });
  } else if (STATE.rulesTab === "dynamic") {
    document.getElementById("btn-dyn-toggle-add").onclick = () => {
      STATE.showAddDynRule = !STATE.showAddDynRule;
      renderCurrentView();
    };
    document.getElementById("btn-dyn-replay").onclick = async () => {
      try {
        const res = await api("/api/dynamic/replay", { method: "POST", body: JSON.stringify({}) });
        await refreshGlobalState();
        toast(`Scanned ${res.events_scanned} batch events -> ${res.dynamic_alerts} dynamic alerts`);
        await renderCurrentView();
      } catch (e) {
        toast(e.message, "err");
      }
    };
    if (STATE.showAddDynRule) {
      const defaultsByKind = {
        velocity: '{"services":["iam","sts"]}',
        sequence: '{"steps":["ListUsers|ListRoles|ListBuckets","CreateAccessKey|GetObject"]}',
        drift: '{"check":["user_agent","region"]}',
        app_anomaly: '{"sensitive_paths":["/.env","/admin","/../"]}',
      };
      document.getElementById("dyn-kind").onchange = (e) => {
        document.getElementById("dyn-cfg").value = defaultsByKind[e.target.value] || "{}";
      };
      document.getElementById("btn-dyn-cancel").onclick = () => {
        STATE.showAddDynRule = false;
        renderCurrentView();
      };
      document.getElementById("btn-dyn-save").onclick = async () => {
        try {
          await api("/api/dynamic/rules", {
            method: "POST",
            body: JSON.stringify({
              name: document.getElementById("dyn-name").value.trim(),
              kind: document.getElementById("dyn-kind").value,
              severity: document.getElementById("dyn-sev").value,
              window_seconds: Number(document.getElementById("dyn-win").value || 60),
              threshold: Number(document.getElementById("dyn-thr").value || 3),
              config: document.getElementById("dyn-cfg").value.trim() || "{}",
              description: document.getElementById("dyn-desc").value.trim(),
            }),
          });
          STATE.showAddDynRule = false;
          await refreshGlobalState();
          toast("Dynamic rule saved");
          await renderCurrentView();
        } catch (err) {
          toast(err.message, "err");
        }
      };
    }
    root.querySelectorAll("[data-dyn-toggle]").forEach((cb) => {
      cb.onchange = async () => {
        await api(`/api/dynamic/rules/${encodeURIComponent(cb.dataset.dynToggle)}`, {
          method: "PATCH",
          body: JSON.stringify({ enabled: cb.checked }),
        });
        toast(cb.checked ? "Dynamic rule enabled" : "Dynamic rule disabled");
      };
    });
    root.querySelectorAll("[data-dyn-del]").forEach((btn) => {
      btn.onclick = async () => {
        await api(`/api/dynamic/rules/${encodeURIComponent(btn.dataset.dynDel)}`, { method: "DELETE" });
        await refreshGlobalState();
        toast("Dynamic rule deleted");
        await renderCurrentView();
      };
    });
    const alertsList = (STATE.dynamicAlertsData && STATE.dynamicAlertsData.alerts) || [];
    root.querySelectorAll("[data-dyn-al-idx]").forEach((tr) => {
      tr.onclick = () => {
        const al = alertsList[Number(tr.dataset.dynAlIdx)];
        if (al) openDrawer("DYNAMIC ALERT", `${al.rule_id} · ${al.rule_name}`, `<pre class="terminal">${esc(JSON.stringify(al, null, 2))}</pre>`);
      };
    });
  } else {
    document.getElementById("btn-save-thresholds").onclick = async () => {
      const det = Number(document.getElementById("th-min-det").value);
      const checked = Array.from(root.querySelectorAll(".th-reg:checked")).map((c) => c.value);
      const extras = document.getElementById("th-extra-regions").value.split(",").map((s) => s.trim()).filter(Boolean);
      const regions = Array.from(new Set([...checked, ...extras]));
      await api("/api/thresholds", {
        method: "PUT",
        body: JSON.stringify({
          budget_usd: Number(document.getElementById("th-budget").value),
          log_retention_days: Number(document.getElementById("th-retention").value),
          min_detection_rate: det,
          max_evasion_rate: Number((1 - det).toFixed(4)),
          max_false_alarm_rate: Number(document.getElementById("th-max-fa").value),
          max_ingest_lag_ms: Number(document.getElementById("th-lag").value),
          collector_timeout_seconds: Number(document.getElementById("th-timeout").value),
          allowed_regions: regions.length ? regions : ["eu-west-1"],
          enable_data_events: document.getElementById("th-data").checked,
          enable_instance: document.getElementById("th-ec2").checked,
        }),
      });
      await refreshGlobalState();
      toast("Thresholds saved");
    };
  }
}

/* ------------------------------------------------------------------ */
/* 8. Logs                                                            */
/* ------------------------------------------------------------------ */

async function renderLogs(root) {
  const qs = new URLSearchParams({
    search: STATE.logsSearch || "",
    alerts_only: STATE.logsAlertsOnly ? "true" : "false",
  });
  if (STATE.logsRunId) qs.set("run_id", STATE.logsRunId);
  if (STATE.logsCloud && STATE.logsCloud !== "all") qs.set("cloud_provider", STATE.logsCloud);
  STATE.logsData = await api(`/api/logs?${qs.toString()}`);
  const d = STATE.logsData;
  const runList = STATE.app.db?.run_list || [];

  const eventsRows = (d.events || [])
    .map(
      (ev, idx) => `
      <tr class="clickable" data-ev-idx="${idx}">
        <td class="mono small-text">${esc((ev.event_time || "").replace("T", " ").replace("Z", ""))}</td>
        <td class="mono"><span class="badge">${esc((ev.cloud_provider || "aws").toUpperCase())}</span> <strong>${esc(ev.event_name)}</strong><div class="small-text muted-text">${esc(ev.event_source || "-")}</div></td>
        <td class="mono small-text">${esc(ev.principal || ev.user_identity_arn || "-")}</td>
        <td class="mono small-text">${esc(ev.resource || "-")}</td>
        <td class="mono small-text">${esc(ev.source_ip || "-")}<div class="small-text muted-text" style="max-width:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(ev.user_agent || "")}">${esc(ev.user_agent || "-")}</div></td>
        <td><span class="badge ${ev.outcome === "denied" || ev.outcome === "error" ? "err" : "ok"}">${esc(ev.error_code ? `err:${ev.error_code}` : (ev.outcome || "ok"))}</span></td>
        <td>${ev.matched_rules ? `<span class="badge err">${esc(ev.matched_rules)}</span>` : `<span class="badge">none</span>`}</td>
      </tr>
    `
    )
    .join("");

  const trialRows = (d.trial_logs || [])
    .map(
      (t) => `
      <tr>
        <td class="mono small-text">${esc(t.trial_id)}</td>
        <td class="mono">${esc(t.technique_id)}</td>
        <td><span class="badge">${esc(t.variant_set)}</span></td>
        <td><span class="badge ${t.attack_succeeded === 1 ? "ok" : "err"}">${t.attack_succeeded === 1 ? "Pass" : "Fail"}</span></td>
        <td><span class="badge ${t.variant_changed === 1 ? "ok" : ""}">${t.variant_changed === 1 ? "Changed" : "Base"}</span></td>
        <td class="small-text">${esc(t.error || "-")}</td>
      </tr>
    `
    )
    .join("");

  const jobRows = (d.jobs || [])
    .map(
      (j) => `
      <tr class="clickable" data-inspect-job="${esc(j.job_id)}">
        <td class="mono">${esc(j.job_id)}</td>
        <td class="mono">${esc(j.kind)}</td>
        <td>${esc(j.title)}</td>
        <td><span class="badge ${j.status === "completed" ? "ok" : j.status === "running" ? "info" : "err"}">${esc(j.status)}</span></td>
        <td class="mono small-text">${esc(j.started_at)}</td>
        <td class="mono">${j.log_count} lines</td>
      </tr>
    `
    )
    .join("");

  root.innerHTML = `
    <div class="card">
      <div class="space-between" style="margin-bottom:14px">
        <div class="subtabs" style="margin-bottom:0;border:none">
          <button type="button" class="subtab ${STATE.logsTab === "events" ? "active" : ""}" data-ltab="events">Cloud SIEM Events (${(d.events || []).length})</button>
          <button type="button" class="subtab ${STATE.logsTab === "trials" ? "active" : ""}" data-ltab="trials">Trials (${(d.trial_logs || []).length})</button>
          <button type="button" class="subtab ${STATE.logsTab === "jobs" ? "active" : ""}" data-ltab="jobs">Jobs (${(d.jobs || []).length})</button>
        </div>

        ${STATE.logsTab === "events"
      ? `
          <div class="row-flex">
            <div style="width:120px">
              <select id="log-cloud">
                <option value="all" ${(STATE.logsCloud || "all") === "all" ? "selected" : ""}>All Clouds</option>
                <option value="aws" ${STATE.logsCloud === "aws" ? "selected" : ""}>AWS</option>
                <option value="gcp" ${STATE.logsCloud === "gcp" ? "selected" : ""}>GCP</option>
                <option value="azure" ${STATE.logsCloud === "azure" ? "selected" : ""}>Azure</option>
              </select>
            </div>
            <div style="width:155px">
              <select id="log-run">
                <option value="">All Runs</option>
                ${runList.map((r) => `<option value="${esc(r.run_id)}" ${STATE.logsRunId === r.run_id ? "selected" : ""}>${esc(r.run_id)}</option>`).join("")}
              </select>
            </div>
            <div style="width:220px">
              ${comboHtml("log-search", STATE.logsSearch, ["GetObject", "ListUsers", "CreateAccessKey", "AssumeRole", "CreateServiceAccountKey", "AccessSecretVersion", "SetIamPolicy", "SecretGet", "roleAssignments/write", "UserSignIn"], { placeholder: "Filter event, cloud, IP, identity..." })}
            </div>
            <label class="check-pill"><input type="checkbox" id="log-alerts-only" ${STATE.logsAlertsOnly ? "checked" : ""} /> Alerts only</label>
            <button type="button" class="btn btn-secondary btn-sm" id="btn-filter-logs">Apply</button>
            <button type="button" class="btn btn-primary btn-sm" id="btn-logs-outcome-rep">Outcome Report</button>
          </div>
        `
      : ""
    }
      </div>

      ${STATE.logsTab === "events"
      ? `
        <div class="card" style="margin-bottom:12px;background:var(--surface-2,transparent);padding:12px">
          <div class="space-between">
            <div>
              <strong>Live Cloud SIEM Collector (Connected Clouds)</strong>
              <span class="small-text muted-text" style="margin-left:8px">Pulls CloudTrail, GCP Cloud Audit Logs, &amp; Azure Activity / Entra logs and evaluates detections automatically.</span>
            </div>
            <div class="row-flex">
              <select id="log-pull-cloud" style="width:165px">
                <option value="connected">All Connected Clouds</option>
                <option value="aws">AWS CloudTrail</option>
                <option value="gcp">GCP Cloud Audit Logs</option>
                <option value="azure">Azure Activity &amp; Entra</option>
              </select>
              <select id="log-pull-hours" style="width:105px">
                <option value="1">Last 1h</option>
                <option value="24" selected>Last 24h</option>
                <option value="168">Last 7d</option>
              </select>
              <button type="button" class="btn btn-primary btn-sm" id="btn-pull-cloud-logs">Pull Live Cloud Logs</button>
            </div>
          </div>
        </div>
        <details class="fold" style="margin-bottom:12px">
          <summary>Or Paste / Ingest JSON Logs Manually (AWS CloudTrail, GCP Audit, Azure Activity / Entra JSON)</summary>
          <div class="form-grid" style="margin-top:8px">
            <textarea id="log-ingest-json" rows="3" placeholder='Paste CloudTrail Records, GCP Audit entries, or Azure Activity / Entra JSON...'></textarea>
            <div class="space-between">
              <select id="log-ingest-cloud" style="max-width:160px">
                <option value="auto">Auto-Detect Cloud</option>
                <option value="aws">AWS CloudTrail</option>
                <option value="gcp">GCP Cloud Audit</option>
                <option value="azure">Azure / Entra</option>
              </select>
              <button type="button" class="btn btn-primary btn-sm" id="btn-ingest-logs">Ingest Logs</button>
            </div>
          </div>
        </details>
        <div class="table-wrap table-wrap-full">
          <table>
            <thead><tr><th>Time (UTC)</th><th>Cloud &amp; Operation</th><th>Principal (Who)</th><th>Target Resource</th><th>Source IP &amp; Tool</th><th>Status</th><th>Matched Rules</th></tr></thead>
            <tbody>${eventsRows || `<tr><td colspan="7" class="muted-text">No events captured. Pull Live Cloud Logs above or launch a campaign.</td></tr>`}</tbody>
          </table>
        </div>
      `
      : STATE.logsTab === "trials"
        ? `
        <div class="table-wrap table-wrap-full">
          <table>
            <thead><tr><th>Trial ID</th><th>Technique</th><th>Set</th><th>Attack</th><th>Diff</th><th>Errors</th></tr></thead>
            <tbody>${trialRows || `<tr><td colspan="6" class="muted-text">No trials recorded.</td></tr>`}</tbody>
          </table>
        </div>
      `
        : `
        <div class="table-wrap table-wrap-full">
          <table>
            <thead><tr><th>Job ID</th><th>Type</th><th>Title</th><th>Status</th><th>Started</th><th>Output</th></tr></thead>
            <tbody>${jobRows || `<tr><td colspan="6" class="muted-text">No background jobs yet.</td></tr>`}</tbody>
          </table>
        </div>
      `
    }
    </div>
  `;

  root.querySelectorAll("[data-ltab]").forEach((b) => {
    b.onclick = () => {
      STATE.logsTab = b.dataset.ltab;
      renderCurrentView();
    };
  });

  if (STATE.logsTab === "events") {
    const applyFilter = () => {
      STATE.logsCloud = document.getElementById("log-cloud").value;
      STATE.logsRunId = document.getElementById("log-run").value;
      STATE.logsSearch = document.getElementById("log-search").value.trim();
      STATE.logsAlertsOnly = document.getElementById("log-alerts-only").checked;
      renderCurrentView();
    };
    document.getElementById("log-cloud").onchange = applyFilter;
    document.getElementById("log-run").onchange = applyFilter;
    document.getElementById("log-alerts-only").onchange = applyFilter;
    document.getElementById("btn-filter-logs").onclick = applyFilter;
    const logsRepBtn = document.getElementById("btn-logs-outcome-rep");
    if (logsRepBtn) {
      logsRepBtn.onclick = () => openOutcomeReportDrawer({
        runId: STATE.logsRunId || "",
        ruleset: STATE.selectedRuleset || "baseline-v1",
        improved: "improved-v1",
        cloudProvider: STATE.logsCloud || "all",
      });
    }
    document.getElementById("log-search").onkeydown = (e) => {
      if (e.key === "Enter") applyFilter();
    };
    document.getElementById("btn-pull-cloud-logs").onclick = async (e) => {
      e.target.disabled = true;
      try {
        const res = await api("/api/clouds/pull", {
          method: "POST",
          body: JSON.stringify({
            cloud_provider: document.getElementById("log-pull-cloud").value,
            hours: Number(document.getElementById("log-pull-hours").value || 24),
            replay_rules: true,
          }),
        });
        await refreshGlobalState();
        toast(`Pulled ${res.total_ingested} cloud SIEM events (${(res.clouds_queried || []).join(", ")})`);
        await renderCurrentView();
      } catch (err) {
        toast(err.message, "err");
      } finally {
        e.target.disabled = false;
      }
    };
    document.getElementById("btn-ingest-logs").onclick = async () => {
      const txt = document.getElementById("log-ingest-json").value.trim();
      if (!txt) {
        toast("Paste JSON log events first", "err");
        return;
      }
      try {
        const res = await api("/api/clouds/ingest", {
          method: "POST",
          body: JSON.stringify({
            json_text: txt,
            cloud_provider: document.getElementById("log-ingest-cloud").value,
          }),
        });
        toast(`Ingested ${res.ingested} events`);
        await renderCurrentView();
      } catch (err) {
        toast(err.message, "err");
      }
    };
  }

  root.querySelectorAll("[data-ev-idx]").forEach((tr) => {
    tr.onclick = () => {
      const ev = d.events[Number(tr.dataset.evIdx)];
      if (!ev) return;
      openDrawer(
        "EVENT DETAILS",
        `${(ev.cloud_provider || "aws").toUpperCase()} · ${ev.event_name}`,
        `
        <div class="form-grid">
          <div class="table-wrap">
            <table><tbody>
              <tr><th>Time</th><td class="mono">${esc(ev.event_time)}</td></tr>
              <tr><th>Service / Source</th><td class="mono">${esc(ev.event_source || "-")} (${esc(ev.source_type || "-")})</td></tr>
              <tr><th>Principal (Who)</th><td class="mono">${esc(ev.principal || ev.user_identity_arn || "-")} (${esc(ev.user_identity_type || "-")})</td></tr>
              <tr><th>Target Resource</th><td class="mono">${esc(ev.resource || "-")}</td></tr>
              <tr><th>Account / Project / Sub</th><td class="mono">${esc(ev.account_scope || "-")} · region ${esc(ev.aws_region || "-")}</td></tr>
              <tr><th>Source IP</th><td class="mono">${esc(ev.source_ip || "-")}</td></tr>
              <tr><th>User-Agent / Tool</th><td class="mono small-text">${esc(ev.user_agent || "-")}</td></tr>
              <tr><th>Outcome / Error</th><td class="mono">${esc(ev.outcome || "success")} ${ev.error_code ? `(${esc(ev.error_code)})` : ""}</td></tr>
              <tr><th>Matched Rules</th><td>${ev.matched_rules ? `<span class="badge err">${esc(ev.matched_rules)}</span>` : `<span class="badge">none</span>`}</td></tr>
              <tr><th>Trial ID</th><td class="mono">${esc(ev.trial_id || "SIEM Pull / External")}</td></tr>
            </tbody></table>
          </div>
          <div class="field">
            <label>Normalized &amp; Raw Cloud Audit Payload</label>
            <pre class="terminal" style="max-height:55vh">${esc(JSON.stringify(ev.raw_json || ev, null, 2))}</pre>
          </div>
        </div>`
      );
    };
  });

  root.querySelectorAll("[data-inspect-job]").forEach((tr) => {
    tr.onclick = async () => {
      const job = await api(`/api/jobs/${tr.dataset.inspectJob}`);
      openDrawer("JOB LOG", job.title, `<pre class="terminal">${esc((job.logs || []).join("\n"))}</pre>`);
    };
  });
}

/* ------------------------------------------------------------------ */
/* 9. CLI Console                                                     */
/* ------------------------------------------------------------------ */

function renderCli(root) {
  const presets = [
    { value: "config connect --mode env_default", hint: "Connect AWS from environment / IAM" },
    { value: "config connect-gcp --mode gcloud_adc", hint: "Connect GCP project / org" },
    { value: "config connect-azure --mode az_cli", hint: "Connect Azure sub / tenant" },
    { value: "logs pull --cloud connected --hours 24", hint: "Pull live SIEM logs (AWS/GCP/Azure)" },
    { value: "proxy status", hint: "Live proxy status" },
    { value: "proxy simulate --scenario multicloud_mixed", hint: "Send AWS/GCP/Azure/Web bursts via proxy" },
    { value: "dynamic loop --mode both", hint: "Run closed-loop evasion verifier" },
    { value: "dynamic audit --ruleset multicloud-v1", hint: "Audit multi-cloud rules" },
    { value: "dynamic enhance --ruleset multicloud-v1", hint: "Build enhanced-v1 rules" },
    { value: "dynamic siem-export --target gcp_logging", hint: "Export Sigma to SIEM queries" },
    { value: "dynamic list", hint: "List dynamic behavioral rules" },
    { value: "dynamic replay", hint: "Run dynamic detection on batch events" },
    { value: "lab doctor", hint: "Diagnostics" },
    { value: "lab status", hint: "Resource census" },
    { value: "attacks list --cloud all", hint: "All AWS/GCP/Azure attacks" },
    { value: "config show", hint: "Thresholds & targets" },
    { value: "variants generate", hint: "Build 5-factor variants" },
    { value: "runner preflight --variant-id T1530-ofat-000 --synthetic", hint: "Preflight test" },
    { value: "analyse report", hint: "Summary report" },
  ];

  let histIdx = -1;
  root.innerHTML = `
    <div class="console-shell">
      <div class="card" style="padding:10px 14px">
        <div class="space-between">
          <div class="row-flex" style="flex:1">
            <strong style="white-space:nowrap">Quick Commands:</strong>
            <select id="cli-preset" style="max-width:440px">
              <option value="">Insert preset command...</option>
              ${presets.map((p) => `<option value="${esc(p.value)}">${esc(p.value)} — ${esc(p.hint)}</option>`).join("")}
            </select>
          </div>
          <div class="row-flex">
            <button type="button" class="btn btn-secondary btn-sm" id="btn-cli-clear">Clear Output</button>
          </div>
        </div>
      </div>

      <div class="terminal console-transcript" id="cli-term">${STATE.cliOutputs.length ? STATE.cliOutputs.map(esc).join("\n\n------------------------------------------------------------\n\n") : "Identity Shield Interactive CLI Terminal\nType any subcommand at the prompt below (e.g. 'attacks list --cloud gcp', 'logs pull --cloud gcp --hours 24', 'lab doctor', 'dynamic loop --mode both') and press Enter."}</div>

      <div class="console-prompt">
        <span class="console-prompt-prefix">identity-shield $</span>
        <input id="cli-input" type="text" placeholder="Type command and press Enter (Up/Down for history)..." autocomplete="off" />
        <button type="button" class="btn btn-primary btn-sm" id="btn-cli-run">Run</button>
      </div>
    </div>
  `;

  const execCmd = async (cmdText) => {
    const clean = cmdText.trim();
    if (!clean) return;
    STATE.cliHistory.unshift(clean);
    histIdx = -1;
    const inp = document.getElementById("cli-input");
    if (inp) inp.value = "";
    const term = document.getElementById("cli-term");
    term.textContent = `Running: ${clean}...\n\n` + (STATE.cliOutputs.join("\n\n------------------------------------------------------------\n\n"));
    try {
      const res = await api("/api/cli/exec", { method: "POST", body: JSON.stringify({ command: clean }) });
      const block = `$ ${res.command}  [exit=${res.returncode}, ${res.duration_s}s]\n${res.stdout || ""}${res.stderr ? "\n[STDERR]\n" + res.stderr : ""}`;
      STATE.cliOutputs.unshift(block.trim());
      term.textContent = STATE.cliOutputs.join("\n\n------------------------------------------------------------\n\n");
      term.scrollTop = 0;
      await refreshGlobalState();
    } catch (e) {
      toast(e.message, "err");
    }
  };

  document.getElementById("cli-preset").onchange = (e) => {
    if (!e.target.value) return;
    const inp = document.getElementById("cli-input");
    if (inp) {
      inp.value = e.target.value;
      inp.focus();
    }
    e.target.value = "";
  };
  document.getElementById("btn-cli-run").onclick = () => execCmd(document.getElementById("cli-input").value);
  document.getElementById("cli-input").onkeydown = (e) => {
    if (e.key === "Enter") {
      execCmd(e.target.value);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (histIdx + 1 < STATE.cliHistory.length) {
        histIdx += 1;
        e.target.value = STATE.cliHistory[histIdx];
      }
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (histIdx > 0) {
        histIdx -= 1;
        e.target.value = STATE.cliHistory[histIdx];
      } else {
        histIdx = -1;
        e.target.value = "";
      }
    }
  };
  document.getElementById("btn-cli-clear").onclick = () => {
    STATE.cliOutputs = [];
    document.getElementById("cli-term").textContent = "Cleared. Type a command below.";
  };
}

function bindNavigationClicks(container) {
  container.querySelectorAll("[data-goto]").forEach((el) => {
    el.onclick = (e) => {
      e.preventDefault();
      if (el.dataset.connCloud) STATE.connCloud = el.dataset.connCloud;
      navigate(el.dataset.goto);
    };
  });
  container.querySelectorAll("[data-copy]").forEach((el) => {
    el.onclick = () => {
      if (navigator.clipboard) navigator.clipboard.writeText(el.dataset.copy || "");
      toast("Copied");
    };
  });
}

/* ------------------------------------------------------------------ */
/* Bootstrap                                                          */
/* ------------------------------------------------------------------ */

document.addEventListener("DOMContentLoaded", async () => {
  tallOverview.addEventListener("change", updateTechniqueRows);
  const sidebarToggle = document.getElementById("sidebar-toggle");
  sidebarToggle.onclick = () => {
    const expanded = sidebarToggle.getAttribute("aria-expanded") !== "true";
    const label = expanded ? "Hide sidebar" : "Show sidebar";
    sidebarToggle.setAttribute("aria-expanded", String(expanded));
    sidebarToggle.setAttribute("aria-label", label);
    sidebarToggle.title = label;
  };
  const menu = document.getElementById("menu-toggle");
  menu.onclick = () => setNavigationOpen(menu.getAttribute("aria-expanded") !== "true");
  document.querySelector(".nav-scrim").onclick = () => { setNavigationOpen(false); menu.focus(); };
  window.matchMedia("(max-width: 820px)").addEventListener("change", () => setNavigationOpen(false));
  document.addEventListener("click", e => {
    closeAllCombos();
    document.querySelectorAll(".status-menu[open], .overview-filters[open]").forEach(details => {
      if (!details.contains(e.target)) details.open = false;
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeAllCombos();
      closeDrawer();
      if (menu.getAttribute("aria-expanded") === "true") {
        setNavigationOpen(false);
        menu.focus();
      }
      document.querySelectorAll(".status-menu[open], .overview-filters[open]").forEach(details => {
        if (details.contains(document.activeElement)) details.querySelector("summary").focus();
        details.open = false;
      });
    }
  });

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.onclick = () => navigate(btn.dataset.view);
  });
  document.querySelectorAll(".topbar [data-goto]").forEach((btn) => {
    btn.onclick = () => {
      if (btn.dataset.connCloud) STATE.connCloud = btn.dataset.connCloud;
      navigate(btn.dataset.goto);
    };
  });
  document.getElementById("drawer-close").onclick = closeDrawer;
  document.getElementById("drawer-backdrop").onclick = closeDrawer;

  document.getElementById("btn-refresh-all").onclick = async () => {
    await refreshGlobalState();
    await renderCurrentView();
    toast("Refreshed");
  };

  document.getElementById("btn-reset-db").onclick = async () => {
    if (!confirm("Reset local SQLite database to 0 runs?")) return;
    await api("/api/db/reset", { method: "POST" });
    STATE.selectedRunId = "";
    STATE.logsRunId = "";
    await refreshGlobalState();
    await renderCurrentView();
    toast("Database reset");
  };

  await renderCurrentView();
});
