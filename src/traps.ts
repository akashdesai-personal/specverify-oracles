import { CACHE_CONTROL_NEGOTIATED, CACHE_CONTROL_PUBLIC, escapeHtml, securityHeaders } from "./security";

export interface TrapTableRow {
  entity: string;
  claim_or_status: string;
  verdict: "PASS" | "CONDITIONAL" | "FAIL" | "INFO";
  detail: string;
}

export interface TrapSection {
  heading: string;
  paragraphs: string[];
  bullets?: string[];
}

export interface TrapFaqItem {
  question: string;
  answer: string;
}

export interface TrapSourceLink {
  label: string;
  url: string;
}

export interface TrapGuide {
  slug: string;
  host: "fips" | "codes";
  title: string;
  shortTitle: string;
  metaDescription: string;
  category: string;
  verifiedAt: string;
  atomicAnswer: string;
  keyFacts: Array<{ label: string; value: string }>;
  comparisonCaption: string;
  comparisonHeaders: [string, string, string, string];
  comparisonRows: TrapTableRow[];
  sections: TrapSection[];
  checklist: string[];
  faqs: TrapFaqItem[];
  sources: TrapSourceLink[];
  relatedLinks: Array<{ label: string; href: string }>;
}

const FIPS_ORIGIN_DEFAULT = "https://fips.specverify.dev";
const CODES_ORIGIN_DEFAULT = "https://codes.specverify.dev";

export const FIPS_TRAPS: readonly TrapGuide[] = [
  {
    slug: "fips-140-2-sunset-vendors",
    host: "fips",
    title: "Post-Sept 21, 2026 FIPS 140-2 Sunset: Historical Certs vs. Active FIPS 140-3 Vendors",
    shortTitle: "FIPS 140-2 Sunset Trap",
    metaDescription:
      "Which enterprise SaaS and cloud vendors rely on Historical FIPS 140-2 CMVP certificates after Sept 21, 2026 vs. validated FIPS 140-3 modules (AWS #5146, GCP #4735/#5104/#5244/#5296, Vercel KMS #5021, GitLab UBI 9).",
    category: "Cryptography / CMVP",
    verifiedAt: "2026-12-23",
    atomicAnswer:
      "On September 21, 2026, NIST moved legacy FIPS 140-2 cryptographic module certificates to the CMVP Historical List. Products still citing FIPS 140-2 certificates—such as Datadog's FIPS Agent (#4282), Okta on-prem agents/OAG (#4215, #4847, #2768, #4743), Slack/Zoom/Figma GovCloud builds, and Supabase HSMs—carry immediate procurement risk for new federal RFPs demanding active FIPS 140-3 validation. By contrast, AWS-LC (#5146), Google Cloud BoringCrypto (#4735, #5104, #5244, #5296), Snowflake (#4924), Vercel KMS (#5021), and GitLab UBI 9 OpenSSL 3.0 FIPS offer active FIPS 140-3 module paths—provided workloads explicitly route to FIPS endpoints.",
    keyFacts: [
      { label: "NIST Cutoff Date", value: "Sept 21, 2026" },
      { label: "Active AWS-LC Cert", value: "CMVP #5146" },
      { label: "Active GCP BCM Certs", value: "#4735, #5104, #5244, #5296" },
      { label: "High-Risk Legacy Cite", value: "Datadog #4282" },
    ],
    comparisonCaption: "Verified CMVP Cryptographic Module Posture (Entering 2027)",
    comparisonHeaders: ["Vendor / Component", "Published Module / Cert", "Post-Sept 2026", "Procurement Caveat"],
    comparisonRows: [
      {
        entity: "AWS (AWS-LC / AL2023 / KMS)",
        claim_or_status: "FIPS 140-3 CMVP #5146",
        verdict: "PASS",
        detail: "Must explicitly enable FIPS endpoints (AWS_USE_FIPS_ENDPOINT=true) and avoid legacy pinned AMIs.",
      },
      {
        entity: "Google Cloud (BoringCrypto)",
        claim_or_status: "FIPS 140-3 #4735, #5104, #5244, #5296",
        verdict: "PASS",
        detail: "CMVP validates individual modules, not GCP monolithically; use Assured Workloads for FedRAMP boundary.",
      },
      {
        entity: "Snowflake FIPS Provider",
        claim_or_status: "FIPS 140-3 CMVP #4924",
        verdict: "PASS",
        detail: "Verify client drivers (JDBC/ODBC/Python) enforce FIPS mode; HIPAA requires Business Critical+.",
      },
      {
        entity: "GitLab (Self-Managed / Dedicated)",
        claim_or_status: "Red Hat UBI 9 OpenSSL 3.0 FIPS + Go 1.24+",
        verdict: "PASS",
        detail: "FedRAMP Moderate (FR2411959145) applies to GitLab Dedicated for Government, not GitLab.com.",
      },
      {
        entity: "Vercel KMS (Module Only)",
        claim_or_status: "FIPS 140-3 CMVP #5021 (AL2023 OpenSSL)",
        verdict: "CONDITIONAL",
        detail: "KMS module is validated, but Vercel platform holds no FedRAMP authorization; BYOC does not satisfy FedRAMP.",
      },
      {
        entity: "Datadog FIPS Agent / Proxy",
        claim_or_status: "FIPS 140-2 CMVP #4282 (Historical)",
        verdict: "FAIL",
        detail: "Standard Agent is non-FIPS; FIPS Agent docs cite Historical #4282. Request updated 140-3 cert before award.",
      },
      {
        entity: "Okta On-Prem Agents & OAG",
        claim_or_status: "FIPS 140-2 #4215, #4847, #2768, #4743",
        verdict: "FAIL",
        detail: "Legacy agent docs cite Historical 140-2 certs. Okta Verify AAL3 requires a FIPS 140-3 Level 2+ TPM.",
      },
      {
        entity: "GovSlack / Zoom Gov / Figma Gov",
        claim_or_status: "Documented FIPS 140-2 in GovCloud",
        verdict: "CONDITIONAL",
        detail: "Isolated FedRAMP environments exist, but public docs still cite FIPS 140-2; confirm SSP 140-3 migration.",
      },
      {
        entity: "Supabase Managed Cloud HSMs",
        claim_or_status: "FIPS 140-2 HSMs (no 140-3 CMVP)",
        verdict: "FAIL",
        detail: "No standalone FIPS 140-3 CMVP certificate or FedRAMP authorization; self-host in GovCloud for CUI.",
      },
    ],
    sections: [
      {
        heading: "Why 'FIPS Compliant' Marketing Fails Post-Sept 2026 Audits",
        paragraphs: [
          "Many SaaS security pages still advertise 'FIPS 140-2 validated encryption' as if the standard remained active for new acquisitions. Following NIST's September 21, 2026 move of FIPS 140-2 certificates to the CMVP Historical List, agencies and CMMC Level 2 assessors treat unmigrated 140-2 certificates as legacy risk rather than greenfield compliance.",
          "The second trap is confusing cryptographic module validation with platform authorization. Vercel's KMS leverages FIPS 140-3 CMVP #5021 via Amazon Linux 2023 OpenSSL, yet Vercel as a SaaS platform holds zero FedRAMP authorization. Procurement must verify both the CMVP certificate number and the FedRAMP System Security Plan (SSP) boundary.",
        ],
      },
      {
        heading: "What Passes Under Strict FIPS 140-3 Review",
        paragraphs: [
          "Active FIPS 140-3 validation requires checking the exact module name, operating environment, and certificate status on NIST's CMVP portal.",
        ],
        bullets: [
          "AWS: AWS-LC FIPS 140-3 CMVP #5146 alongside KMS, CloudHSM, and AL2023 builds, accessed via explicit regional FIPS endpoints.",
          "Google Cloud: BoringCrypto Module (BCM) certificates #4735, #5104, #5244, and #5296 scoped to specific GCP services.",
          "Snowflake: FIPS Provider CMVP #4924 with FIPS-enforced client drivers.",
          "GitLab: Red Hat UBI 9 OpenSSL 3.0 FIPS provider paired with Go 1.24+ cryptographic tooling inside GitLab Dedicated for Government.",
        ],
      },
    ],
    checklist: [
      "Pull the exact CMVP certificate number—never accept 'FIPS-ready' or 'FIPS-compatible' PDFs.",
      "Verify the certificate is on the Active Validation List (not Historical List as of Sept 21, 2026).",
      "Confirm client SDKs, agents, and proxies route strictly to regional FIPS endpoints (e.g., AWS_USE_FIPS_ENDPOINT=true).",
      "Separate module validation (e.g., Vercel KMS #5021) from FedRAMP Marketplace ATO scope.",
    ],
    faqs: [
      {
        question: "What happened to FIPS 140-2 certificates on September 21, 2026?",
        answer:
          "NIST moved FIPS 140-2 validated cryptographic module certificates to the CMVP Historical List on September 21, 2026. While existing deployed systems may be governed by transitional agency risk acceptances, new federal procurements requiring validated cryptography look for active FIPS 140-3 certificates.",
      },
      {
        question: "Does Datadog for Government satisfy strict FIPS 140-3 requirements?",
        answer:
          "Datadog for Government (FR2023864279A) holds FedRAMP High authorization, but its public FIPS Agent and Proxy documentation cites FIPS 140-2 CMVP #4282. Buyers facing strict post-Sept-2026 FIPS 140-3 audits must request Datadog's updated FIPS 140-3 agent certificate before award.",
      },
      {
        question: "Is Okta still valid for federal IAM after the FIPS 140-2 sunset?",
        answer:
          "Okta holds FedRAMP High (Gov High Cloud) and Moderate (Regulated Cloud) authorizations, but legacy on-premises agents and Okta Access Gateway docs cite Historical FIPS 140-2 certs (#4215, #4847, #2768, #4743). Confirm the exact FIPS 140-3 module version in Okta's FedRAMP SSP for any on-prem component.",
      },
      {
        question: "Does using a FIPS 140-3 KMS module make Vercel FedRAMP Authorized?",
        answer:
          "No. Vercel KMS uses FIPS 140-3 CMVP #5021 (Amazon Linux 2023 OpenSSL), but Vercel is not listed on the FedRAMP Marketplace and BYOC does not substitute for a FedRAMP boundary.",
      },
    ],
    sources: [
      { label: "NIST CMVP Module Search & Certificate #4924 (Snowflake)", url: "https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4924" },
      { label: "AWS FIPS 140-3 Compliance Documentation", url: "https://aws.amazon.com/compliance/fips/" },
      { label: "Google Cloud FIPS Compliance", url: "https://cloud.google.com/security/compliance/fips-140-validated" },
      { label: "Datadog FIPS Agent Configuration Docs", url: "https://docs.datadoghq.com/agent/configuration/fips-compliance/" },
      { label: "GitLab FIPS Compliance (UBI 9)", url: "https://docs.gitlab.com/development/fips_gitlab/" },
      { label: "Supabase Security Overview", url: "https://supabase.com/security" },
    ],
    relatedLinks: [
      { label: "Filter vendors by FIPS 140-3 in Solver", href: "/solver?fips=validated" },
      { label: "Compare AWS vs GCP vs Snowflake", href: "/compare?vendors=aws,gcp,snowflake" },
      { label: "FedRAMP Diff Ledger", href: "/changelog" },
    ],
  },
  {
    slug: "hipaa-baa-enterprise-tax",
    host: "fips",
    title: "The HIPAA BAA 'Enterprise Tax': Self-Serve Pro Add-Ons vs. Enterprise Gates vs. Total Bans",
    shortTitle: "HIPAA BAA Enterprise Tax",
    metaDescription:
      "Compare real HIPAA BAA pricing gates across SaaS vendors: self-serve add-ons (Vercel +$350/mo, Supabase Team $599/mo+, Zoom Pro, Atlassian Standard, Dropbox Standard Team) vs. Enterprise-only walls (Cloudflare, Slack, Notion, Linear, HubSpot, Snowflake Business Critical) vs. Figma's total PHI ban.",
    category: "Healthcare / HIPAA",
    verifiedAt: "2026-12-23",
    atomicAnswer:
      "A vendor claiming 'HIPAA compliant' on its trust page rarely includes a Business Associate Agreement (BAA) on entry plans. SaaS BAA access splits into three tiers: (1) self-serve or mid-tier add-ons such as Vercel Pro (+$350/mo), Supabase Team ($599/mo+ plus HIPAA add-on), Zoom Workplace Pro ($16.99/user/mo monthly, Free excluded), Atlassian Standard+, and Dropbox Standard Team (3-user min); (2) Enterprise-only gates at Cloudflare, Slack (Enterprise Grid), Notion, Linear, HubSpot, and Snowflake (Business Critical Edition); and (3) total prohibitions like Figma, which signs zero BAAs and forbids PHI in its Acceptable Use Policy.",
    keyFacts: [
      { label: "Vercel Pro Add-On", value: "+$350 / mo" },
      { label: "Supabase Minimum", value: "Team $599/mo+ & add-on" },
      { label: "Snowflake Minimum", value: "Business Critical" },
      { label: "Figma BAA Status", value: "None (PHI Prohibited)" },
    ],
    comparisonCaption: "Minimum Plan Required to Execute a HIPAA BAA (Dec 2026)",
    comparisonHeaders: ["Vendor", "Minimum BAA Tier", "Gate Type", "Hidden Exclusion / Trap"],
    comparisonRows: [
      {
        entity: "Vercel",
        claim_or_status: "Pro (+$350/mo add-on) or Enterprise",
        verdict: "PASS",
        detail: "Hobby tier excluded; confirm eligible edge/serverless features inside BAA scope.",
      },
      {
        entity: "Supabase",
        claim_or_status: "Team ($599/mo+) + paid HIPAA add-on",
        verdict: "PASS",
        detail: "Free/Pro excluded; requires customer-managed RLS, PITR, SSL enforcement, and HSM/crypto review.",
      },
      {
        entity: "Zoom",
        claim_or_status: "Workplace Pro ($16.99/user/mo; $14.16 annual) / Business / Enterprise",
        verdict: "PASS",
        detail: "Free Basic strictly excluded. Third-party apps, AI Companion, and PSTN/SMS require scope review.",
      },
      {
        entity: "Atlassian",
        claim_or_status: "Standard, Premium, or Enterprise (Jira/Confluence/JSM)",
        verdict: "PASS",
        detail: "Free/trial excluded; third-party Marketplace apps excluded; no PHI in issue titles/metadata.",
      },
      {
        entity: "Dropbox",
        claim_or_status: "Standard Team (3-user min)",
        verdict: "PASS",
        detail: "Personal Basic/Plus/Family and single-user Pro strictly excluded. Dropbox Sign uses separate contract.",
      },
      {
        entity: "Cloudflare",
        claim_or_status: "Enterprise Plan only",
        verdict: "CONDITIONAL",
        detail: "Free/Pro/Business excluded; confirm Workers, AI Gateway, and beta products in BAA addendum.",
      },
      {
        entity: "Slack",
        claim_or_status: "Enterprise Grid + HIPAA config",
        verdict: "CONDITIONAL",
        detail: "Free/Pro/Business+ excluded; PHI banned in channel names, display names, and unapproved bots.",
      },
      {
        entity: "Notion",
        claim_or_status: "Enterprise Plan only",
        verdict: "CONDITIONAL",
        detail: "Free/Plus/Business excluded; PHI banned in page/workspace titles, file names, and Notion AI unless reviewed.",
      },
      {
        entity: "Linear",
        claim_or_status: "Enterprise Plan only",
        verdict: "CONDITIONAL",
        detail: "Free/Basic/Business excluded; pasted patient stack traces in bug reports violate HIPAA.",
      },
      {
        entity: "HubSpot",
        claim_or_status: "Enterprise + Sensitive Data enabled",
        verdict: "CONDITIONAL",
        detail: "Free/Starter/Pro excluded; email tracking, SMS, and marketing blasts cannot carry PHI.",
      },
      {
        entity: "Snowflake",
        claim_or_status: "Business Critical Edition or VPS",
        verdict: "CONDITIONAL",
        detail: "Standard AND Enterprise editions cannot store PHI—Tri-Secret Secure/PrivateLink gated to Business Critical+.",
      },
      {
        entity: "Figma",
        claim_or_status: "Not Available on ANY Tier",
        verdict: "FAIL",
        detail: "AUP explicitly prohibits uploading PHI—even real patient screenshots inside design mockups.",
      },
    ],
    sections: [
      {
        heading: "Three Distinct Ways Budgets Blow Up During Healthcare Procurement",
        paragraphs: [
          "Early-stage digital health teams routinely build prototypes on Pro or Business plans expecting to 'check the HIPAA box' before launch. At tools like Slack, Notion, Linear, Cloudflare, and HubSpot, there is no self-serve BAA add-on—you must jump straight to annual Enterprise sales contracts with seat minimums.",
          "Snowflake creates a subtle variant of the Enterprise tax: even Enterprise Edition is ineligible for PHI. Healthcare warehouses must buy Business Critical Edition (or Virtual Private Snowflake) before countersigning a BAA. Conversely, Figma offers no BAA at any price, turning routine product mockups containing unredacted EHR screenshots into reportable breaches.",
        ],
      },
      {
        heading: "Why 'Service-Level Exclusions' Still Catch Enterprise Buyers",
        paragraphs: [
          "Signing the BAA does not cover every field or feature. Across Atlassian, Slack, and Notion, metadata—page titles, channel names, issue summaries, and user profiles—is explicitly carved out because it surfaces in unencrypted notifications, search indexes, and email digests.",
        ],
      },
    ],
    checklist: [
      "Verify the exact plan SKU that unlocks a countersigned BAA—never rely on generic 'HIPAA compliant' badges.",
      "Budget for Enterprise seat floors (Slack Grid, Notion, Linear, HubSpot, Cloudflare) or Business Critical (Snowflake) before locking architecture.",
      "Ban PHI from design tools lacking a BAA (Figma) using synthetic patient fixtures in Storybook/mocks.",
      "Audit metadata exclusions: keep PHI out of issue titles, channel names, URLs, logs, and email subjects.",
    ],
    faqs: [
      {
        question: "Which popular developer SaaS platforms offer a HIPAA BAA without an Enterprise contract?",
        answer:
          "Vercel (Pro +$350/mo add-on), Supabase (Team $599/mo+ plus paid HIPAA add-on), Zoom Workplace Pro ($16.99/user/mo billed monthly, Free excluded), Atlassian (Standard/Premium), and Dropbox (Standard Team, 3-user minimum) offer BAAs below custom Enterprise tiers.",
      },
      {
        question: "Does Figma sign a HIPAA BAA for Enterprise or Figma for Government?",
        answer:
          "No. Figma does not offer a HIPAA BAA on any tier, and its Acceptable Use Policy explicitly prohibits uploading Protected Health Information (PHI)—including real patient screenshots inside design mocks.",
      },
      {
        question: "Can Snowflake Standard or Enterprise editions legally store PHI?",
        answer:
          "No. Snowflake requires Business Critical Edition (or Virtual Private Snowflake) plus a countersigned BAA to store PHI and unlock Tri-Secret Secure customer-managed keys.",
      },
      {
        question: "Does Cloudflare Pro or Business include a HIPAA BAA?",
        answer:
          "No. Cloudflare restricts HIPAA BAAs exclusively to Enterprise contracts and only covers explicitly enumerated services listed in the BAA addendum.",
      },
    ],
    sources: [
      { label: "Vercel Security & HIPAA Documentation", url: "https://vercel.com/security" },
      { label: "Supabase HIPAA Compliance Guide", url: "https://supabase.com/docs/guides/security/hipaa-compliance" },
      { label: "Atlassian HIPAA Compliance Resources", url: "https://www.atlassian.com/trust/compliance/resources/hipaa" },
      { label: "Notion HIPAA Compliance Help", url: "https://www.notion.com/help/hipaa" },
      { label: "Linear HIPAA Documentation", url: "https://linear.app/hipaa" },
      { label: "HubSpot HIPAA Legal Terms", url: "https://knowledge.hubspot.com/account-security/store-sensitive-data" },
      { label: "Snowflake Legal & Compliance", url: "https://www.snowflake.com/en/legal/compliance/" },
      { label: "Figma Security & Governance", url: "https://www.figma.com/security/" },
    ],
    relatedLinks: [
      { label: "Filter HIPAA-eligible vendors in Solver", href: "/solver?hipaa=required" },
      { label: "Compare Vercel vs Supabase vs Cloudflare", href: "/compare?vendors=vercel,supabase,cloudflare" },
      { label: "Request a $49 Audit Dossier", href: "/dossier-request" },
    ],
  },
  {
    slug: "govramp-member-vs-authorized",
    host: "fips",
    title: "GovRAMP 'Premier Member' ≠ GovRAMP Authorized: Avoiding the SLED Marketing Trap",
    shortTitle: "GovRAMP Member Trap",
    metaDescription:
      "Why 'GovRAMP Premier Member' (e.g., Twilio) is a paid organizational membership—NOT a security authorization—and how to verify real GovRAMP Authorized Product List (APL) vendors.",
    category: "State & Local / GovRAMP",
    verifiedAt: "2026-12-23",
    atomicAnswer:
      "GovRAMP (formerly StateRAMP) separates paid organizational memberships from security authorizations. A vendor displaying a 'GovRAMP Premier Member' badge—most famously Twilio—is funding industry participation and task forces, NOT holding a security authorization for its cloud products. Only listings on the official GovRAMP Authorized Product List (APL) (such as AWS GovCloud, GCP Assured Workloads, GitLab Dedicated SR25098, Zoom for Government, and Snowflake GovCloud) satisfy state and local cybersecurity procurement mandates.",
    keyFacts: [
      { label: "Former Program Name", value: "StateRAMP → GovRAMP" },
      { label: "Premier Member", value: "Membership Only (No ATO)" },
      { label: "Twilio Status", value: "Premier Member ≠ Authorized" },
      { label: "Verified Example", value: "GitLab Dedicated SR25098" },
    ],
    comparisonCaption: "GovRAMP Membership vs. Actual Authorization Status",
    comparisonHeaders: ["Vendor", "Program Label", "Verdict", "Verification Note"],
    comparisonRows: [
      {
        entity: "Twilio (Core APIs / Flex)",
        claim_or_status: "GovRAMP Premier Member",
        verdict: "FAIL",
        detail: "Organizational membership only. Twilio core APIs/Flex are NEITHER FedRAMP NOR GovRAMP Authorized.",
      },
      {
        entity: "GitLab Dedicated for Gov",
        claim_or_status: "GovRAMP SR25098 / FedRAMP FR2411959145",
        verdict: "PASS",
        detail: "Authorized status covers Dedicated for Government only—commercial GitLab.com is out of scope.",
      },
      {
        entity: "Zoom for Government",
        claim_or_status: "GovRAMP Moderate / TX-RAMP Level 2",
        verdict: "PASS",
        detail: "Isolated zoomgov.com environment; commercial zoom.us is NOT authorized.",
      },
      {
        entity: "AWS (GovCloud / US East-West)",
        claim_or_status: "Authorized via FedRAMP Reciprocity",
        verdict: "PASS",
        detail: "Verify exact partition (aws-us-gov for High/ITAR) and inherit controls properly.",
      },
      {
        entity: "Google Cloud",
        claim_or_status: "Authorized (High; Assured Workloads)",
        verdict: "PASS",
        detail: "Requires deploying inside an Assured Workloads folder enforcing US/compliance controls.",
      },
      {
        entity: "Snowflake",
        claim_or_status: "Authorized / Fast-Track Eligible",
        verdict: "PASS",
        detail: "High requires AWS GovCloud or Azure Gov; AWS commercial US East/West is Moderate only.",
      },
      {
        entity: "HubSpot",
        claim_or_status: "TX-RAMP only (No GovRAMP / FedRAMP)",
        verdict: "FAIL",
        detail: "State-specific TX-RAMP certification does not substitute for GovRAMP APL or federal FedRAMP.",
      },
    ],
    sections: [
      {
        heading: "How the 'Premier Member' Badge Misleads SLED Buyers",
        paragraphs: [
          "State, Local, and Education (SLED) RFP evaluators frequently scan slide decks for a GovRAMP logo and assume parity with FedRAMP Authorized. GovRAMP explicitly runs two separate tracks: paid organizational membership tiers (which grant sponsorship visibility and seats on working groups such as AI security task forces) and the rigorous Third-Party Assessment Organization (3PAO) security authorization track culminating in the Authorized Product List (APL).",
          "Twilio illustrates the gap clearly: it is a prominent GovRAMP Premier Member, yet its core programmable communications APIs and Flex contact center carry neither FedRAMP authorization nor GovRAMP product authorization. Treating the Premier Member logo as an ATO exposes public agencies to audit findings.",
        ],
      },
      {
        heading: "The Three-Step Check Before Signing Any SLED Contract",
        paragraphs: [
          "Never accept a slide deck badge without independently verifying the SKU and authorization ID:",
        ],
        bullets: [
          "Search the official GovRAMP Authorized Product List (APL) or cross-check FedRAMP Marketplace IDs for Fast-Track reciprocity.",
          "Confirm the exact status string: 'Authorized' or 'Provisionally Authorized' vs. 'Member', 'Active', or 'In Progress'.",
          "Match the contracted domain and SKU (e.g., zoomgov.com, GitLab Dedicated SR25098, Assured Workloads folder) to the listing.",
        ],
      },
    ],
    checklist: [
      "Reject 'GovRAMP Premier Member' logos as proof of product security authorization.",
      "Require the vendor's exact GovRAMP APL ID (e.g., SR25098) or FedRAMP Marketplace ID for Fast-Track reciprocity.",
      "Confirm whether state-only frameworks (like TX-RAMP) meet your multi-state SLED RFP mandate.",
      "Verify the exact SaaS SKU/URL covered by the authorization letter.",
    ],
    faqs: [
      {
        question: "Is Twilio GovRAMP Authorized?",
        answer:
          "No. Twilio is a GovRAMP Premier Member—an organizational partnership/membership tier—not a FedRAMP Authorized provider. Always verify individual product listings on the official GovRAMP Authorized Product List (APL).",
      },
      {
        question: "What is the difference between GovRAMP and StateRAMP?",
        answer:
          "GovRAMP is the current name for the organization formerly known as StateRAMP. It provides standardized cloud security authorization frameworks used by state, local, and education (SLED) governments, including Fast-Track reciprocity for existing FedRAMP authorizations.",
      },
      {
        question: "Does a TX-RAMP certification equal GovRAMP Authorization?",
        answer:
          "No. TX-RAMP is a Texas-specific program administered by the Texas Department of Information Resources. While some GovRAMP-authorized vendors (like Zoom for Government) also hold TX-RAMP, vendors holding only TX-RAMP (such as HubSpot) are not automatically GovRAMP Authorized.",
      },
    ],
    sources: [
      { label: "GovRAMP Program Participants & Membership Directory", url: "https://govramp.org/" },
      { label: "FedRAMP Official Marketplace", url: "https://marketplace.fedramp.gov/" },
      { label: "Twilio Security Overview", url: "https://www.twilio.com/en-us/security" },
      { label: "GitLab Dedicated for Government (FR2411959145)", url: "https://marketplace.fedramp.gov/products/FR2411959145" },
      { label: "Zoom for Government", url: "https://www.zoomgov.com/" },
    ],
    relatedLinks: [
      { label: "Filter GovRAMP-authorized vendors in Solver", href: "/solver?govramp=required" },
      { label: "Inspect Twilio compliance profile", href: "/vendor/twilio" },
      { label: "Inspect GitLab compliance profile", href: "/vendor/gitlab" },
    ],
  },
  {
    slug: "govcloud-boundary-split",
    host: "fips",
    title: "The GovCloud Boundary Split: Commercial APIs That Fail FedRAMP Despite a Vendor Badge",
    shortTitle: "GovCloud Boundary Split",
    metaDescription:
      "Even when a vendor holds a FedRAMP Marketplace badge, calling the commercial API fails compliance. Exact endpoint splits for OpenAI (gov.api.openai.com/v1), Cloudflare for Government, GitLab Dedicated (FR2411959145), GCP Assured Workloads, and Vercel BYOC.",
    category: "FedRAMP Boundaries",
    verifiedAt: "2026-12-23",
    atomicAnswer:
      "A vendor's FedRAMP logo almost never covers its commercial domain or default API endpoint. Routing federal traffic to api.openai.com instead of https://gov.api.openai.com/v1 exits OpenAI's FedRAMP 20x Moderate boundary (FR2533155773). The same split hits Cloudflare (requires Cloudflare for Government FR2000863987A), GitLab (requires GitLab Dedicated for Government FR2411959145), Google Cloud (requires an Assured Workloads folder), and Vercel (BYOC does not create a FedRAMP boundary at all).",
    keyFacts: [
      { label: "OpenAI Gov Endpoint", value: "gov.api.openai.com/v1" },
      { label: "OpenAI Marketplace ID", value: "FR2533155773 (20x Mod)" },
      { label: "GitLab Marketplace ID", value: "FR2411959145 (Mod)" },
      { label: "Cloudflare Gov ID", value: "FR2000863987A (High)" },
    ],
    comparisonCaption: "Commercial vs. Authorized Endpoint & Tenant Split",
    comparisonHeaders: ["Vendor", "In-Scope Authorized Boundary", "Verdict", "Out-of-Scope Trap That Fails Audits"],
    comparisonRows: [
      {
        entity: "OpenAI API Platform",
        claim_or_status: "https://gov.api.openai.com/v1 (FR2533155773)",
        verdict: "CONDITIONAL",
        detail: "Commercial https://api.openai.com/v1 is OUT OF SCOPE. FR2533155773 is 20x Moderate, not High/IL4+.",
      },
      {
        entity: "Cloudflare",
        claim_or_status: "Cloudflare for Government (FR2000863987A)",
        verdict: "CONDITIONAL",
        detail: "Commercial Free/Pro/Business and standard Enterprise tenants are NOT FedRAMP High.",
      },
      {
        entity: "GitLab",
        claim_or_status: "GitLab Dedicated for Government (FR2411959145)",
        verdict: "CONDITIONAL",
        detail: "Commercial GitLab.com SaaS is NOT FedRAMP authorized; isolated single-tenant Dedicated required.",
      },
      {
        entity: "Google Cloud (GCP)",
        claim_or_status: "Assured Workloads folder (FR1805751477)",
        verdict: "CONDITIONAL",
        detail: "No separate air-gapped GovCloud URL—deploying outside an Assured Workloads folder breaks boundary controls.",
      },
      {
        entity: "Slack / Zoom / Datadog",
        claim_or_status: "slack-gov.com / zoomgov.com / ddog-gov.com",
        verdict: "CONDITIONAL",
        detail: "Commercial slack.com, zoom.us, and US1/US3/US5 Datadog sites are separate non-GovCloud tenants.",
      },
      {
        entity: "Vercel (Including BYOC)",
        claim_or_status: "No FedRAMP Authorization",
        verdict: "FAIL",
        detail: "Vercel BYOC deploys into your VPC/account, but the Vercel control plane is NOT FedRAMP authorized.",
      },
    ],
    sections: [
      {
        heading: "Why Base-URL Configuration Is Now a Compliance Control",
        paragraphs: [
          "During rapid AI and cloud rollouts, developers copy quickstart SDK snippets pointing at commercial base URLs. OpenAI's FedRAMP 20x Moderate authorization (FR2533155773, authorized January 9, 2026) illustrates the risk sharply: leaving OPENAI_BASE_URL at the default https://api.openai.com/v1 quietly routes controlled data outside the authorized boundary instead of https://gov.api.openai.com/v1.",
          "Worse, teams assume 'Moderate' covers DoD or CUI High workloads. For FedRAMP High or IL4+, OpenAI workloads must instead route through an authorized High/IL4+ host such as Azure OpenAI Government rather than direct FR2533155773.",
        ],
      },
      {
        heading: "The 'BYOC Inheritance' Fallacy",
        paragraphs: [
          "Running compute inside your own AWS GovCloud account does not automatically inherit FedRAMP authorization for a SaaS vendor's control plane. If deployment orchestration, telemetry, build logs, or secret metadata flow through a commercial SaaS control plane—as with Vercel BYOC or non-GovCloud CI/CD runners—the boundary is broken and fails 3PAO scoping.",
        ],
      },
    ],
    checklist: [
      "Hardcode and CI-lint exact government API base URLs (e.g., https://gov.api.openai.com/v1, ddog-gov.com, slack-gov.com).",
      "Match your procurement PO SKU to the exact FedRAMP Marketplace Package ID (FR2533155773, FR2411959145, FR2000863987A).",
      "On GCP, verify every regulated project lives inside an Assured Workloads folder enforcing location/personnel access rules.",
      "Never treat BYOC or 'hosted on AWS' marketing as equivalent to a vendor-held FedRAMP ATO.",
    ],
    faqs: [
      {
        question: "Which OpenAI endpoint is covered by FedRAMP 20x Moderate (FR2533155773)?",
        answer:
          "API requests inside the FedRAMP 20x Moderate boundary must route to https://gov.api.openai.com/v1. The commercial https://api.openai.com/v1 endpoint is out of scope.",
      },
      {
        question: "Does standard commercial Cloudflare Enterprise satisfy FedRAMP High?",
        answer:
          "No. FedRAMP High coverage requires contracting Cloudflare for Government (FR2000863987A) rather than standard commercial Free, Pro, Business, or Enterprise tenants.",
      },
      {
        question: "Does Vercel BYOC satisfy FedRAMP or CMMC Level 2?",
        answer:
          "No. BYOC does not give Vercel's platform a FedRAMP Marketplace authorization; federal workloads requiring an authorized PaaS/edge plane must use a FedRAMP-authorized provider boundary.",
      },
      {
        question: "Does Google Cloud require a separate GovCloud login domain?",
        answer:
          "No. Instead of a physically air-gapped GovCloud partition, Google Cloud enforces FedRAMP and GovRAMP boundaries via Assured Workloads folders on commercial US regions.",
      },
    ],
    sources: [
      { label: "OpenAI Marketplace Package FR2533155773", url: "https://marketplace.fedramp.gov/products/FR2533155773" },
      { label: "Cloudflare for Government FR2000863987A", url: "https://marketplace.fedramp.gov/products/FR2000863987A" },
      { label: "GitLab Dedicated for Government FR2411959145", url: "https://marketplace.fedramp.gov/products/FR2411959145" },
      { label: "Google Cloud FedRAMP Overview", url: "https://cloud.google.com/security/compliance/fedramp" },
      { label: "SpecVerify FedRAMP 652-Product Directory", url: "https://fips.specverify.dev/fedramp" },
    ],
    relatedLinks: [
      { label: "Filter vendors allowing commercial cloud only", href: "/solver?fedramp=required&govcloud_ok=false" },
      { label: "Inspect OpenAI compliance profile", href: "/vendor/openai" },
      { label: "Inspect Cloudflare compliance profile", href: "/vendor/cloudflare" },
    ],
  },
];

export const CODES_TRAPS: readonly TrapGuide[] = [
  {
    slug: "texas-2026-nec-vs-local",
    host: "codes",
    title: "Texas 2026 NEC (TDLR) vs. Local Municipal 2023 NEC: The Dallas & San Antonio Trap",
    shortTitle: "TX 2026 NEC vs. Local",
    metaDescription:
      "Texas TDLR enforced the 2026 NEC statewide effective Sept 1, 2026—while Dallas Chapter 56 (Ord. 33081) and San Antonio local ordinances still reference the 2023 NEC. How to avoid permit rejections.",
    category: "Texas / Electrical",
    verifiedAt: "2026-12-23",
    atomicAnswer:
      "Texas electrical permitting entering 2027 carries a statewide-vs-local split. The Texas Department of Licensing and Regulation (TDLR) adopted the 2026 NEC statewide effective September 1, 2026, yet major municipalities including Dallas (Chapter 56, Ord. 33081) and San Antonio continue referencing the 2023 NEC in local ordinances—creating dual compliance tension during plan review and state electrician licensing enforcement. Houston pairs TDLR's 2026 NEC with local 2023 amendments and live SolarAPP+ adoption.",
    keyFacts: [
      { label: "TX TDLR Effective Date", value: "Sept 1, 2026 (2026 NEC)" },
      { label: "Dallas Local Code", value: "2023 NEC (Ch. 56 Ord. 33081)" },
      { label: "San Antonio Local Code", value: "2023 NEC (2024 IBC/IRC)" },
      { label: "Houston SolarAPP+", value: "Live (SolarAPP+ Adopted)" },
    ],
    comparisonCaption: "Major Texas Cities: Building, Energy & Electrical Split (Dec 2026)",
    comparisonHeaders: ["City", "Local IBC / IECC", "Local NEC vs. TDLR", "Permitting Trap"],
    comparisonRows: [
      {
        entity: "Dallas",
        claim_or_status: "2021 IBC / 2021 IECC",
        verdict: "CONDITIONAL",
        detail: "Ch. 56 Ord. 33081 cites 2023 NEC while TDLR enforces 2026 NEC statewide (eff. Sep 1, 2026). No SolarAPP+.",
      },
      {
        entity: "San Antonio",
        claim_or_status: "2024 IBC / 2021 IECC retained",
        verdict: "CONDITIONAL",
        detail: "Adopted 2024 IBC/IRC (Apr 2025) but retained 2021 IECC; local 2023 NEC vs. TDLR 2026 NEC tension.",
      },
      {
        entity: "Houston",
        claim_or_status: "2021 IBC / 2021 IECC",
        verdict: "PASS",
        detail: "Aligns with TX TDLR 2026 NEC (local 2023 amendments). Live SolarAPP+; strict Ch. 19 floodplain rules.",
      },
      {
        entity: "Austin",
        claim_or_status: "2021 IBC / 2021 IECC (local)",
        verdict: "INFO",
        detail: "Verify Austin Energy solar/interconnection rules and local municipal electrical amendments vs. TDLR baseline.",
      },
    ],
    sections: [
      {
        heading: "Why Dual NEC Citations Cause Plan-Check Delays",
        paragraphs: [
          "Under Texas Occupations Code Chapter 1305, TDLR sets the statewide electrical code baseline (now the 2026 NEC as of September 1, 2026) governing licensed electricians outside or alongside municipal amendments. Home-rule cities can amend or lag in updating local chapters, which leaves Dallas (Chapter 56 Ord. 33081) and San Antonio citing the 2023 NEC on municipal portals while state-licensed contractors are legally tested and governed against the 2026 NEC.",
          "Contractors submitting solar, EV charger, or commercial TI drawings should never assume the older 2023 NEC satisfies both the local AHJ reviewer and state enforcement on newer AFCI/GFCI, ESS, or rapid-shutdown revisions.",
        ],
      },
      {
        heading: "Non-Electrical Texas Gotchas Worth Catching Early",
        paragraphs: [
          "Beyond the NEC edition split, Texas permitting projects routinely hit three local code divergences:",
        ],
        bullets: [
          "San Antonio adopted 2024 IBC and 2024 IRC (effective April 1, 2025) but intentionally excluded 2024 IECC, retaining 2021 IECC.",
          "Dallas's 2025 missing-middle ordinance expands IRC scope up to 3-story, 8-unit residential buildings.",
          "Houston uses Uniform Mechanical Code (UMC) and Uniform Plumbing Code (UPC) rather than IMC/IPC, alongside strict Chapter 19 floodplain freeboard.",
        ],
      },
    ],
    checklist: [
      "Explicitly annotate on electrical sheet sets whether the AHJ expects 2023 NEC local amendments or 2026 NEC TDLR compliance.",
      "Confirm GFCI/AFCI, service load calculation, and energy-storage disconnects against the stricter requirement between 2023 and 2026 NEC.",
      "Verify Texas Accessibility Standards (TDLR TAS) filing on commercial projects exceeding $50,000.",
      "Check municipal solar portal eligibility: Houston supports SolarAPP+, whereas Dallas (DallasNow) and San Antonio (BuildSA/CPS Energy) do not.",
    ],
    faqs: [
      {
        question: "When did the 2026 NEC take effect in Texas?",
        answer:
          "The Texas Department of Licensing and Regulation (TDLR) statewide adoption of the 2026 National Electrical Code (NEC) took effect on September 1, 2026.",
      },
      {
        question: "Why do Dallas and San Antonio still show 2023 NEC?",
        answer:
          "Dallas Chapter 56 (Ord. 33081) and San Antonio's local electrical ordinance still reference the 2023 NEC during transition while TDLR enforces the 2026 NEC statewide. Always confirm the controlling edition with the plan reviewer before finalizing electrical drawings.",
      },
      {
        question: "Which major Texas city supports SolarAPP+ automated residential solar permitting?",
        answer:
          "Houston is a live SolarAPP+ adopter via the Houston Permitting Center. Dallas uses DallasNow and San Antonio uses BuildSA alongside CPS Energy portals.",
      },
    ],
    sources: [
      { label: "Texas TDLR Electricians Program", url: "https://www.tdlr.texas.gov/electricians/" },
      { label: "City of Dallas Development Services", url: "https://dallascityhall.com/departments/sustainabledevelopment/buildinginspection" },
      { label: "City of San Antonio DSD", url: "https://www.sa.gov/Directory/Departments/DSD" },
      { label: "Houston Permitting Center", url: "https://www.houstonpermittingcenter.org/" },
      { label: "NFPA NEC Enforcement Maps", url: "https://www.nfpa.org/education-and-research/electrical/nec-enforcement-maps" },
    ],
    relatedLinks: [
      { label: "Compare Dallas vs San Antonio vs Houston", href: "/compare?cities=dallas,san-antonio,houston" },
      { label: "Dallas Building Code Profile", href: "/city/dallas" },
      { label: "San Antonio Building Code Profile", href: "/city/san-antonio" },
    ],
  },
  {
    slug: "florida-fbc-9th-edition-cutoff",
    host: "codes",
    title: "Florida 9th Edition FBC Cutoff (Dec 31, 2026) & Miami-Dade 4 PM Dec 30 Portal Cliff",
    shortTitle: "FL 9th Ed. FBC Cutoff",
    metaDescription:
      "Statewide 9th Edition (2026) Florida Building Code (2024 I-Codes + 2023 NEC) takes effect Dec 31, 2026. Exact Miami-Dade HVHZ 175+ mph NOA rules and the Dec 30 4:00 PM RER portal cutoff.",
    category: "Florida / HVHZ",
    verifiedAt: "2026-12-23",
    atomicAnswer:
      "Florida transitions from the 8th Edition (2023) FBC to the 9th Edition (2026) FBC—incorporating the 2024 I-Codes, 2023 NEC, and ASHRAE 90.1-2022—on December 31, 2026. In Miami-Dade County's High-Velocity Hurricane Zone (HVHZ), RER enforces a hard online portal cutoff of 4:00 PM on December 30, 2026 to vest under the outgoing 8th Edition. Every submission after 4:00 PM faces full redesign to the 9th Edition, ASCE 7-22 wind loads (175+ mph), and valid Miami-Dade Notice of Acceptance (NOA) product approvals.",
    keyFacts: [
      { label: "9th Ed. FBC Effective", value: "Dec 31, 2026" },
      { label: "Miami-Dade Cutoff", value: "4:00 PM Dec 30, 2026" },
      { label: "Base Model Codes", value: "2024 I-Codes + 2023 NEC" },
      { label: "HVHZ Wind Speed", value: "175+ mph + NOA Required" },
    ],
    comparisonCaption: "Florida 8th Edition vs. 9th Edition FBC Code Stack",
    comparisonHeaders: ["Code Discipline", "8th Ed. (Thru Dec 30, 2026)", "Verdict", "9th Ed. (Eff. Dec 31, 2026)"],
    comparisonRows: [
      {
        entity: "Building / Residential",
        claim_or_status: "2021 IBC / 2021 IRC",
        verdict: "CONDITIONAL",
        detail: "Upgrades to 2024 IBC / 2024 IRC basis with updated Florida & HVHZ amendments.",
      },
      {
        entity: "Energy Conservation",
        claim_or_status: "2021 IECC / ASHRAE 90.1-2019",
        verdict: "CONDITIONAL",
        detail: "Upgrades to 2024 IECC / ASHRAE 90.1-2022 baseline.",
      },
      {
        entity: "Electrical (NEC)",
        claim_or_status: "2020 NEC",
        verdict: "CONDITIONAL",
        detail: "Jumps to 2023 NEC—impacts solar, ESS, EV, and service disconnect/GFCI rules.",
      },
      {
        entity: "Miami-Dade HVHZ Wind",
        claim_or_status: "175+ mph + Miami-Dade NOA",
        verdict: "FAIL",
        detail: "ASCE 7-22 updates in 9th Ed.; no SolarAPP+—requires PE-stamped wind-load calcs & impact NOAs.",
      },
    ],
    sections: [
      {
        heading: "Why December 30 at 4:00 PM Is a Hard Financial Cliff",
        paragraphs: [
          "The Miami-Dade County Department of Regulatory and Economic Resources (RER) issued formal notice that applications and plans submitted via the online portal after 4:00 PM on December 30, 2026 automatically fall under the 9th Edition (2026) FBC. Drafts sitting incomplete in the portal do NOT vest—minimum submittal requirements must be met prior to the cutoff.",
          "Builders operating 'Master Model' or 'Cookie Cutter' repeat plans must re-engineer and re-stamp those architectural and structural packages for 2024 I-Codes and 2023 NEC. Expired pre-cutoff applications require written extension requests to the Building Official (RER-SPA@miamidade.gov) within 180 days of expiration showing good-faith pursuit, or else new fees and full 9th Edition compliance apply.",
        ],
      },
      {
        heading: "HVHZ Notice of Acceptance (NOA) & Solar Permitting Reality",
        paragraphs: [
          "Exterior glazing, doors, roofing, shutters, and racking attachments in Miami-Dade HVHZ require valid Miami-Dade Notice of Acceptance (NOA) impact-test approvals rated for 175+ mph design wind speeds. Because of HVHZ engineering and coastal flood zone (VE/AE) elevation rules, Miami-Dade does not participate in SolarAPP+; PE-stamped wind-load calculations are mandatory.",
        ],
      },
    ],
    checklist: [
      "Lock complete, intake-ready Miami-Dade RER portal uploads well before 4:00 PM on December 30, 2026 to vest under 8th Edition.",
      "For post-cutoff filings, update all energy forms (ASHRAE 90.1-2022), electrical sheets (2023 NEC), and ASCE 7-22 wind calcs.",
      "Verify active (non-expired) Miami-Dade NOA numbers for every roof, glazing, door, and racking assembly.",
      "Update repeat Master Model / Cookie Cutter plan sets proactively before submitting 2027 lots.",
    ],
    faqs: [
      {
        question: "When does the 9th Edition (2026) Florida Building Code take effect?",
        answer:
          "The 9th Edition (2026) Florida Building Code takes effect statewide on December 31, 2026, adopting the 2024 I-Codes, 2023 NEC, and ASHRAE 90.1-2022.",
      },
      {
        question: "What is the Miami-Dade RER portal cutoff to remain under the 8th Edition FBC?",
        answer:
          "4:00 PM on December 30, 2026. Applications submitted after 4:00 PM or failing minimum intake requirements automatically fall under the 9th Edition (2026) FBC.",
      },
      {
        question: "Does Miami-Dade support SolarAPP+ for residential rooftop solar?",
        answer:
          "No. Because Miami-Dade sits inside the High-Velocity Hurricane Zone (HVHZ), rooftop solar requires PE-stamped wind-load calculations and HVHZ-compliant product approvals.",
      },
    ],
    sources: [
      { label: "Miami-Dade County RER Building Division", url: "https://www.miamidade.gov/global/economy/building/home.page" },
      { label: "Florida Building Commission", url: "https://www.floridabuilding.org/" },
      { label: "DOE BECP State Code Portal", url: "https://www.energycodes.gov/state-portal" },
      { label: "NFPA NEC Enforcement Maps", url: "https://www.nfpa.org/education-and-research/electrical/nec-enforcement-maps" },
    ],
    relatedLinks: [
      { label: "Miami-Dade Building Code Profile", href: "/city/miami-dade" },
      { label: "Florida State Baseline", href: "/state/fl" },
      { label: "Run the Code & Permit Solver", href: "/solver?city=miami-dade&project_type=residential_solar" },
    ],
  },
  {
    slug: "chicago-romex-ban-and-title-14n",
    host: "codes",
    title: "Chicago Romex Ban (Title 14E EMT Conduit) & Phase 3 Title 14N Energy Code (Dec 1, 2026)",
    shortTitle: "Chicago Conduit & Title 14N",
    metaDescription:
      "Chicago Title 14E prohibits NM/Romex cable and mandates EMT or rigid metal conduit. Plus Phase 3 Construction Codes Modernization (Title 14N Energy Transformation Code) mandatory Dec 1, 2026.",
    category: "Illinois / Chicago Custom Code",
    verifiedAt: "2026-12-23",
    atomicAnswer:
      "Chicago operates one of the nation's most distinctive municipal code stacks. Under Chicago Electrical Code Title 14E (2017 NEC basis), nonmetallic-sheathed cable (NM/Romex) is prohibited—requiring EMT or rigid metal conduit across virtually all residential and commercial wiring. Separately, Phase 3 of the Construction Codes Modernization Initiative became mandatory on December 1, 2026, enforcing the 2026 Chicago Energy Transformation Code (Title 14N) alongside updated Mechanical (Title 14M) and Fuel Gas (Title 14G) codes, with electrification-readiness, EV-ready, and solar-ready provisions.",
    keyFacts: [
      { label: "NM / Romex Cable", value: "BANNED (EMT/Rigid Req.)" },
      { label: "Title 14N Mandatory", value: "Dec 1, 2026 (Phase 3)" },
      { label: "Optional Early Opt-In", value: "Oct 1 – Nov 30, 2026" },
      { label: "Electrical Basis", value: "Title 14E (2017 NEC)" },
    ],
    comparisonCaption: "Chicago Custom Code Stack vs. Standard Illinois / Model Code Assumptions",
    comparisonHeaders: ["Discipline", "Standard US Assumption", "Verdict", "Chicago Reality (Dec 2026)"],
    comparisonRows: [
      {
        entity: "Residential Wiring",
        claim_or_status: "NM-B / Romex cable",
        verdict: "FAIL",
        detail: "Prohibited by Title 14E. EMT or rigid metal conduit required; Illinois-licensed electrician mandatory.",
      },
      {
        entity: "Energy Code (Title 14N)",
        claim_or_status: "2021/2024 IECC template",
        verdict: "CONDITIONAL",
        detail: "2026 Chicago Energy Transformation Code (Title 14N) mandatory Dec 1, 2026; signed IL architect/PE statement required.",
      },
      {
        entity: "1–3 Family Residential",
        claim_or_status: "Standalone IRC",
        verdict: "FAIL",
        detail: "Chicago does NOT adopt the IRC—governed by Chicago Building Code Title 14B (2018 IBC basis).",
      },
      {
        entity: "Low-Rise vs. Commercial Line",
        claim_or_status: "3 stories (standard IECC)",
        verdict: "INFO",
        detail: "Title 14N residential energy rules cover R-2/R-3/R-4/R-5 up to 4 stories above grade; 5+ stories = commercial.",
      },
      {
        entity: "Rooftop Solar Permitting",
        claim_or_status: "SolarAPP+ instant permit",
        verdict: "FAIL",
        detail: "No SolarAPP+. Requires Chicago DOB online submittal, IL-licensed electrician, and EMT conduit.",
      },
    ],
    sections: [
      {
        heading: "Phase 3 Modernization Timeline (Adopted June 17, 2026)",
        paragraphs: [
          "On June 17, 2026, Chicago City Council enacted Phase 3 of its Construction Codes Modernization Initiative, refreshing the 2026 Energy Transformation Code (Title 14N), 2026 Mechanical Code (Title 14M), and 2026 Fuel Gas Code (Title 14G), with conforming updates across Titles 14A, 14B, and 14R.",
          "After an optional opt-in window starting October 1, 2026, the 2026 package became mandatory on December 1, 2026 for all new building permit applications. Architectural submittals must carry an Energy Code Compliance Statement signed by an Illinois-licensed architect or PE.",
        ],
      },
      {
        heading: "Electrification-Ready, Solar-Ready & the Romex Cost Shock",
        paragraphs: [
          "Out-of-market developers routinely underbid Chicago renovations by assuming Romex wiring and standard IRC framing rules. Title 14E's metal conduit mandate dramatically raises labor and material costs for EV chargers, heat pumps, ADUs, and residential rewires. Meanwhile, Title 14N adds electrification-ready pre-wiring for gas stoves, dryers, and water heaters, solar-ready roof zones on applicable low-rise commercial/multifamily buildings, tighter thermal envelope bridging rules, and EV-ready parking requirements.",
        ],
      },
    ],
    checklist: [
      "Price every electrical bid (residential, EV, solar, ADU) for EMT or rigid metal conduit—never NM/Romex.",
      "Design all permit applications filed on or after Dec 1, 2026 to the 2026 Title 14N / 14M / 14G code package.",
      "Budget for electrification-ready pre-wiring (dedicated panels/circuits) on residential projects retaining gas appliances.",
      "Include an Energy Code Compliance Statement signed by an Illinois-licensed architect or PE.",
    ],
    faqs: [
      {
        question: "Is NM/Romex cable allowed in Chicago residential renovations?",
        answer:
          "No. Chicago Electrical Code Title 14E prohibits NM/Romex cable and mandates metal conduit (EMT or rigid) for virtually all residential and commercial wiring.",
      },
      {
        question: "When did Chicago Title 14N Phase 3 become mandatory?",
        answer:
          "Optional early opt-in opened October 1, 2026, and the 2026 Chicago Energy Transformation Code (Title 14N) became mandatory for all new permit applications on December 1, 2026.",
      },
      {
        question: "Does Chicago use the International Residential Code (IRC)?",
        answer:
          "No. Chicago does not adopt a standalone IRC; 1- to 3-family residential buildings are governed by Chicago Building Code Title 14B (based on the 2018 IBC).",
      },
    ],
    sources: [
      { label: "Chicago Department of Buildings (DOB)", url: "https://www.chicago.gov/city/en/depts/bldgs.html" },
      { label: "DOE BECP State Code Portal", url: "https://www.energycodes.gov/state-portal" },
      { label: "NFPA NEC Enforcement Maps", url: "https://www.nfpa.org/education-and-research/electrical/nec-enforcement-maps" },
    ],
    relatedLinks: [
      { label: "Chicago Building Code Profile", href: "/city/chicago" },
      { label: "Run Chicago Commercial TI / EV Solver", href: "/solver?city=chicago&project_type=ev_charger" },
      { label: "Illinois State Baseline", href: "/state/il" },
    ],
  },
  {
    slug: "california-ab130-reach-code-freeze",
    host: "codes",
    title: "California 2025 Title 24 (LSC & Heat-Pump Baseline) + AB 130 Reach-Code Freeze (2025–2031)",
    shortTitle: "CA Title 24 & AB 130 Freeze",
    metaDescription:
      "2025 California Title 24 Part 6 (eff. Jan 1, 2026) switched from TDV to 30-year LSC and made heat pumps the statewide residential baseline—while AB 130 froze new local residential reach codes from Oct 1, 2025 to Jun 1, 2031.",
    category: "California / Energy & Housing",
    verifiedAt: "2026-12-23",
    atomicAnswer:
      "Two opposing rules govern California permitting in 2026–2027. First, the 2025 California Title 24 Part 6 Energy Code (effective January 1, 2026) replaced Time Dependent Valuation (TDV) with a 30-year Long-Term System Cost (LSC) metric, established heat-pump space and water heating as the residential prescriptive baseline, and transitioned HERS to ECC verification. Second, AB 130 imposed a nearly six-year moratorium (October 1, 2025 – June 1, 2031) freezing NEW state and local residential building-standard amendments and reach codes—leaving only pre-Sept 30, 2025 equivalents, narrow General Plan/Housing Element exceptions, wildfire/emergency safety, and non-residential reach codes active.",
    keyFacts: [
      { label: "2025 Title 24 Effective", value: "Jan 1, 2026" },
      { label: "Energy Metric", value: "30-yr LSC (replaces TDV)" },
      { label: "AB 130 Moratorium", value: "Oct 1, 2025 – Jun 1, 2031" },
      { label: "Residential Scope", value: "New Reach Codes Frozen" },
    ],
    comparisonCaption: "California Local City Differences Under Title 24 + AB 130 (Dec 2026)",
    comparisonHeaders: ["City", "Solar Permitting", "Verdict", "Local Overlay & Utility Trap"],
    comparisonRows: [
      {
        entity: "Los Angeles (LADBS)",
        claim_or_status: "Custom PermitLA / ePlanLA (SB 379)",
        verdict: "INFO",
        detail: "Not on SolarAPP+. LADWP territory is exempt from CPUC NEM 3.0 export cuts. Strict hillside/WUI rules.",
      },
      {
        entity: "San Francisco (SFDBI)",
        claim_or_status: "Live SolarAPP+",
        verdict: "PASS",
        detail: "PG&E NEM 3.0 favors paired battery storage. Better Roofs & commercial decarbonization overlays remain active.",
      },
      {
        entity: "San Jose (PBCE)",
        claim_or_status: "SJPermits.org (No SolarAPP+)",
        verdict: "CONDITIONAL",
        detail: "Residential reach-code expansion constrained by AB 130; non-residential decarbonization remains active.",
      },
      {
        entity: "San Diego (DSD)",
        claim_or_status: "Internal DSD instant portal (SB 379)",
        verdict: "INFO",
        detail: "Coastal Commission overlays west of coastal line add discretionary review beyond ministerial ADU/solar.",
      },
      {
        entity: "Sacramento",
        claim_or_status: "Live SolarAPP+ (City & County)",
        verdict: "PASS",
        detail: "SMUD municipal utility (outside NEM 3.0) enforces its own Solar and Storage Rate (SSR).",
      },
    ],
    sections: [
      {
        heading: "What AB 130 Actually Freezes—and What It Doesn't",
        paragraphs: [
          "Enacted in June 2025 as part of California's housing budget trailer bill package, AB 130 halted both the California Building Standards Commission (CBSC) and local cities/counties from adopting new residential building-standard modifications between October 1, 2025 and June 1, 2031.",
          "Critical carve-outs remain legally enforceable: (1) local standards 'substantially equivalent' to ordinances already in effect on September 30, 2025; (2) narrowly scoped updates tied to a Housing Element / General Plan approved on or before June 10, 2025; (3) emergency health-and-safety rules (such as wildfire hardening); and (4) non-residential/commercial reach codes, which AB 130 does not freeze.",
        ],
      },
      {
        heading: "Why Municipal Utilities Change Solar ROI More Than Code Editions",
        paragraphs: [
          "All five largest California cities share the exact same 2025 California Building Code (2024 IBC), Residential Code (2024 IRC), Electrical Code (2023 NEC), and Title 24 Part 6 baseline—yet residential solar economics diverge sharply by utility territory. LADWP (Los Angeles) and SMUD (Sacramento) are municipal utilities outside CPUC NEM 3.0 export cuts, whereas PG&E (San Francisco, San Jose) and SDG&E (San Diego) heavily reward paired battery storage.",
        ],
      },
    ],
    checklist: [
      "Run 2025 Title 24 energy models using the new 30-year LSC metric and heat-pump baseline (not legacy TDV).",
      "Before redesigning a residential project for a newly announced local reach code, verify it qualifies under an AB 130 exception.",
      "Check non-residential/commercial reach codes separately—AB 130 freezes residential units only.",
      "Confirm utility territory (LADWP/SMUD vs. PG&E/SCE/SDG&E) and SB 379 portal path (SolarAPP+ vs. custom portal).",
    ],
    faqs: [
      {
        question: "What are the exact dates of California's AB 130 residential reach-code freeze?",
        answer:
          "AB 130 prohibits new state and local residential building standard amendments and reach codes from October 1, 2025 through June 1, 2031, subject to narrow statutory exceptions (pre-Sept 30, 2025 equivalents, pre-June 10, 2025 General Plan/Housing Element alignment, and emergency health/safety standards).",
      },
      {
        question: "Does AB 130 block commercial or non-residential reach codes in California?",
        answer:
          "No. AB 130 targets residential building standards; cities such as San Francisco and San Jose continue enforcing and updating non-residential decarbonization and commercial reach codes.",
      },
      {
        question: "What changed in 2025 CA Title 24 Part 6 on January 1, 2026?",
        answer:
          "Title 24 Part 6 (effective January 1, 2026) replaced Time Dependent Valuation (TDV) with 30-year Long-Term System Cost (LSC), set heat pumps for space and water heating as the statewide residential prescriptive baseline, and shifted HERS field verification to ECC.",
      },
    ],
    sources: [
      { label: "California Building Standards Commission (CBSC)", url: "https://www.dgs.ca.gov/BSC" },
      { label: "California Energy Commission — Title 24 Standards", url: "https://www.energy.ca.gov/programs-and-topics/programs/building-energy-efficiency-standards" },
      { label: "NREL SolarAPP+", url: "https://www.gosolarapp.org/" },
      { label: "LADBS Permitting Portal", url: "https://www.ladbs.org/" },
      { label: "SFDBI Permitting", url: "https://www.sf.gov/departments--department-building-inspection" },
    ],
    relatedLinks: [
      { label: "Compare LA vs SF vs San Diego vs Sacramento", href: "/compare?cities=los-angeles,san-francisco,san-diego,sacramento" },
      { label: "California State Baseline", href: "/state/ca" },
      { label: "Heat Pump Solver (San Francisco)", href: "/solver?city=san-francisco&project_type=heat_pump" },
    ],
  },
];

const FIPS_BY_SLUG = new Map<string, TrapGuide>(FIPS_TRAPS.map((t) => [t.slug, t]));
const CODES_BY_SLUG = new Map<string, TrapGuide>(CODES_TRAPS.map((t) => [t.slug, t]));

export function getFipsTrapSitemapPaths(): string[] {
  return ["/traps", ...FIPS_TRAPS.map((t) => `/traps/${t.slug}`)];
}

export function getCodesTrapSitemapPaths(): string[] {
  return ["/traps", ...CODES_TRAPS.map((t) => `/traps/${t.slug}`)];
}

const CSS = `
:root{--bg:#f8fafc;--surface:#fff;--ink:#0f172a;--muted:#475569;--line:#e2e8f0;--accent:#0369a1;--accent-bg:#f0f9ff;--ok:#15803d;--ok-bg:#f0fdf4;--warn:#b45309;--warn-bg:#fffbeb;--bad:#b91c1c;--bad-bg:#fef2f2;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--sans:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
*{box-sizing:border-box}
body{margin:0;font-family:var(--sans);background:var(--bg);color:var(--ink);line-height:1.55;font-size:15px}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1040px;margin:0 auto;padding:0 20px}
header.site{background:#0f172a;color:#f8fafc;border-bottom:1px solid #1e293b}
header.site .wrap{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:14px 20px;flex-wrap:wrap}
.brand{color:#fff;font-weight:700;font-size:17px;letter-spacing:-0.02em;display:flex;flex-direction:column;line-height:1.15}
.brand small{font-weight:400;font-size:11px;color:#94a3b8;letter-spacing:0.02em}
nav.primary{display:flex;gap:16px;flex-wrap:wrap;font-size:14px}
nav.primary a{color:#cbd5e1;font-weight:500}nav.primary a:hover{color:#fff;text-decoration:none}
main.wrap{padding:28px 20px 48px}
.crumbs{font-size:13px;color:var(--muted);margin-bottom:10px}
h1{font-size:27px;line-height:1.22;margin:0 0 10px;letter-spacing:-0.02em}
h2{font-size:20px;margin:26px 0 10px;letter-spacing:-0.01em}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:16px 0}
.atomic{background:var(--accent-bg);border:1px solid #bae6fd;border-left:4px solid var(--accent);border-radius:8px;padding:14px 18px;margin:14px 0 20px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;margin:16px 0}
.stat{background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.stat .k{font-size:11px;text-transform:uppercase;letter-spacing:0.05em;color:var(--muted)}
.stat .v{font-size:16px;font-weight:700;margin-top:4px;color:var(--ink)}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11.5px;font-weight:700;border:1px solid var(--line);background:#f1f5f9;color:var(--ink);white-space:nowrap}
.badge.ok{background:var(--ok-bg);border-color:#bbf7d0;color:var(--ok)}
.badge.warn{background:var(--warn-bg);border-color:#fde68a;color:var(--warn)}
.badge.bad{background:var(--bad-bg);border-color:#fecaca;color:var(--bad)}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13.5px;margin:8px 0}
th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#f1f5f9;font-weight:600;color:#334155;font-size:12px;text-transform:uppercase;letter-spacing:0.03em}
details{border-bottom:1px solid var(--line);padding:10px 0}
details:last-child{border-bottom:none}
summary{font-weight:600;cursor:pointer;list-style:none}
summary::before{content:"+ ";color:var(--accent);font-weight:700}
details[open] summary::before{content:"− "}
details p{margin:8px 0 2px;color:#334155}
.cta-box{background:#0f172a;color:#f8fafc;border-radius:10px;padding:20px 22px;margin:24px 0;display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}
.cta-box a.btn{background:#38bdf8;color:#0f172a;font-weight:700;padding:10px 16px;border-radius:7px;white-space:nowrap}
.cta-box a.btn:hover{background:#7dd3fc;text-decoration:none}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:14px;margin:18px 0}
.grid .card{margin:0;display:flex;flex-direction:column;gap:8px}
.cat{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:var(--accent)}
footer.site{border-top:1px solid var(--line);background:var(--surface);padding:20px 0;font-size:13px;color:var(--muted)}
footer.site .cols{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap}
`;

function verdictBadge(v: TrapTableRow["verdict"]): string {
  if (v === "PASS") return `<span class="badge ok">PASS</span>`;
  if (v === "CONDITIONAL") return `<span class="badge warn">CONDITIONAL</span>`;
  if (v === "FAIL") return `<span class="badge bad">TRAP / FAIL</span>`;
  return `<span class="badge">INFO</span>`;
}

function preferredFormat(request: Request, url: URL): "html" | "md" | "json" {
  const qf = url.searchParams.get("format")?.toLowerCase();
  if (qf === "markdown" || qf === "md") return "md";
  if (qf === "json") return "json";
  const accept = (request.headers.get("Accept") || "").toLowerCase();
  if (accept.includes("text/markdown")) return "md";
  if (accept.includes("application/json") && !accept.includes("text/html")) return "json";
  return "html";
}

function buildHeaders(contentType: string, cacheControl: string, extra?: Record<string, string>): Headers {
  const h = securityHeaders(contentType, cacheControl);
  h.set("Vary", "Accept");
  if (extra) {
    for (const [k, v] of Object.entries(extra)) h.set(k, v);
  }
  return h;
}

function safeJsonLd(obj: unknown): string {
  return JSON.stringify(obj).replace(/</g, "\\u003c");
}

function renderShell(
  host: "fips" | "codes",
  title: string,
  description: string,
  canonicalUrl: string,
  mdUrl: string | null,
  jsonLdObj: unknown | null,
  body: string,
  robots?: string
): string {
  const isFips = host === "fips";
  const brandTitle = isFips ? "SpecVerify FIPS" : "SpecVerify Codes";
  const brandSub = isFips
    ? "FedRAMP · FIPS 140-3 · HIPAA BAA"
    : "IBC · IRC · IECC · NEC · SolarAPP+";
  const navHtml = isFips
    ? `<a href="/#vendors">Vendors</a><a href="/fedramp">FedRAMP</a><a href="/solver">Solver</a><a href="/compare">Compare</a><a href="/about">About</a><a href="/contact">Contact</a>`
    : `<a href="/#cities">Cities</a><a href="/#states">States</a><a href="/solver">Solver</a><a href="/compare">Compare</a><a href="/about">About</a><a href="/contact">Contact</a>`;
  const footerExtra = isFips
    ? `<a href="/changelog">Changelog</a><a href="/traps">Trap Guides</a>`
    : `<a href="/address">Address Lookup</a><a href="/traps">Trap Guides</a>`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title>
<meta name="description" content="${escapeHtml(description)}">
${robots ? `<meta name="robots" content="${escapeHtml(robots)}">` : ""}
<link rel="canonical" href="${escapeHtml(canonicalUrl)}">
${mdUrl ? `<link rel="alternate" type="text/markdown" href="${escapeHtml(mdUrl)}">` : ""}
<style>${CSS}</style>
${jsonLdObj ? `<script type="application/ld+json">${safeJsonLd(jsonLdObj)}</script>` : ""}
</head>
<body>
<header class="site">
  <div class="wrap">
    <a class="brand" href="/">
      <span>${brandTitle}</span>
      <small>${brandSub}</small>
    </a>
    <nav class="primary" aria-label="Primary">${navHtml}</nav>
  </div>
</header>
<main class="wrap">
${body}
</main>
<footer class="site">
  <div class="wrap cols">
    <div>
      <strong>SpecVerify Media</strong> · Primary-source compliance trap analyses (verified 2026-12-23). Informational only — not legal or audit advice.
    </div>
    <div style="display:flex;gap:14px;flex-wrap:wrap;align-items:center">
      ${footerExtra}
      <a href="/about">About</a>
      <a href="/privacy">Privacy</a>
      <a href="/terms">Terms</a>
      <a href="/contact">Contact</a>
      <a href="https://specverify.dev">SpecVerify Hub</a>
    </div>
  </div>
</footer>
</body>
</html>`;
}

function renderTrapIndexHtml(host: "fips" | "codes", traps: readonly TrapGuide[], origin: string): string {
  const isFips = host === "fips";
  const heading = isFips
    ? "Enterprise Compliance Trap Guides (Late 2026)"
    : "US Building Code & Permitting Trap Guides (Late 2026)";
  const intro = isFips
    ? "Primary-source counter-positioning analyses documenting where vendor badges, legacy FIPS 140-2 certificates, self-serve HIPAA exclusions, and commercial API endpoints fail real federal, SLED, and healthcare audits."
    : "Primary-source analyses covering late-2026 statewide-vs-local code splits, portal vesting cliffs, EMT conduit bans, and state reach-code moratoriums that stall real permits.";
  const cards = traps
    .map(
      (t) => `<article class="card">
        <span class="cat">${escapeHtml(t.category)}</span>
        <h2 style="margin:0;font-size:18px"><a href="/traps/${escapeHtml(t.slug)}">${escapeHtml(t.shortTitle)}</a></h2>
        <p style="margin:0;font-size:14px;color:var(--muted)">${escapeHtml(t.metaDescription)}</p>
        <div style="margin-top:auto;padding-top:8px;font-size:13px">
          <a href="/traps/${escapeHtml(t.slug)}">Read guide &rarr;</a> &middot;
          <a href="/traps/${escapeHtml(t.slug)}.md">Markdown</a>
        </div>
      </article>`
    )
    .join("");
  const body = `
    <div class="crumbs"><a href="/">Home</a> / Trap Guides</div>
    <h1>${escapeHtml(heading)}</h1>
    <div class="atomic">${escapeHtml(intro)}</div>
    <div class="grid">${cards}</div>
    <div class="cta-box">
      <div>
        <strong style="font-size:16px">${isFips ? "$49 Timestamped Vendor Security & FIPS 140-3 Due-Diligence PDF" : "$29 Timestamped Address Building-Code & AHJ Compliance Brief"}</strong><br>
        <span style="font-size:13px;color:#cbd5e1">Early-access primary-source evidence pack for procurement, security review, or permit submittals.</span>
      </div>
      <a class="btn" href="/dossier-request">Request Early-Access Dossier</a>
    </div>`;
  return renderShell(
    host,
    `${heading} — ${isFips ? "SpecVerify FIPS" : "SpecVerify Codes"}`,
    intro,
    `${origin}/traps`,
    `${origin}/traps.md`,
    null,
    body
  );
}

function renderTrapDetailHtml(trap: TrapGuide, origin: string): string {
  const isFips = trap.host === "fips";
  const canonicalUrl = `${origin}/traps/${trap.slug}`;
  const mdUrl = `${origin}/traps/${trap.slug}.md`;

  const faqJsonLd = {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: trap.faqs.map((f) => ({
      "@type": "Question",
      name: f.question,
      acceptedAnswer: {
        "@type": "Answer",
        text: f.answer,
      },
    })),
  };

  const factsHtml = trap.keyFacts
    .map(
      (f) => `<div class="stat"><div class="k">${escapeHtml(f.label)}</div><div class="v">${escapeHtml(f.value)}</div></div>`
    )
    .join("");

  const tableRows = trap.comparisonRows
    .map(
      (r) => `<tr>
        <td><strong>${escapeHtml(r.entity)}</strong></td>
        <td>${escapeHtml(r.claim_or_status)}</td>
        <td>${verdictBadge(r.verdict)}</td>
        <td>${escapeHtml(r.detail)}</td>
      </tr>`
    )
    .join("");

  const sectionsHtml = trap.sections
    .map((s) => {
      const paras = s.paragraphs.map((p) => `<p>${escapeHtml(p)}</p>`).join("");
      const bullets = s.bullets
        ? `<ul>${s.bullets.map((b) => `<li>${escapeHtml(b)}</li>`).join("")}</ul>`
        : "";
      return `<h2>${escapeHtml(s.heading)}</h2>${paras}${bullets}`;
    })
    .join("");

  const checklistHtml = trap.checklist.map((c) => `<li>${escapeHtml(c)}</li>`).join("");
  const faqsHtml = trap.faqs
    .map(
      (f) => `<details><summary>${escapeHtml(f.question)}</summary><p>${escapeHtml(f.answer)}</p></details>`
    )
    .join("");
  const sourcesHtml = trap.sources
    .map(
      (s) => `<li><a href="${escapeHtml(s.url)}" rel="noopener noreferrer">${escapeHtml(s.label)}</a></li>`
    )
    .join("");
  const relatedHtml = trap.relatedLinks
    .map((l) => `<a href="${escapeHtml(l.href)}">${escapeHtml(l.label)}</a>`)
    .join(" &middot; ");

  const dossierTitle = isFips
    ? "$49 Timestamped Vendor Security & FIPS 140-3 Due-Diligence PDF (Early Access)"
    : "$29 Timestamped Primary-Source Building-Code & AHJ Compliance Brief (Early Access)";
  const dossierSub = isFips
    ? "Export primary-source CMVP, FedRAMP boundary, GovRAMP, and HIPAA BAA citations for audit files."
    : "Lock exact IBC/IRC/IECC/NEC editions, transition cutoffs, and local amendment citations for permit packets.";

  const body = `
    <div class="crumbs"><a href="/">Home</a> / <a href="/traps">Trap Guides</a> / ${escapeHtml(trap.shortTitle)}</div>
    <span class="cat">${escapeHtml(trap.category)} &middot; Verified ${escapeHtml(trap.verifiedAt)}</span>
    <h1>${escapeHtml(trap.title)}</h1>
    <div class="atomic">
      <strong>Direct Answer:</strong> ${escapeHtml(trap.atomicAnswer)}
    </div>
    <div class="stats">${factsHtml}</div>
    <div class="card">
      <h2 style="margin-top:0">${escapeHtml(trap.comparisonCaption)}</h2>
      <div class="table-wrap">
        <table>
          <thead><tr>${trap.comparisonHeaders.map((h) => `<th>${escapeHtml(h)}</th>`).join("")}</tr></thead>
          <tbody>${tableRows}</tbody>
        </table>
      </div>
    </div>
    ${sectionsHtml}
    <div class="card">
      <h2 style="margin-top:0">Verification Checklist</h2>
      <ul>${checklistHtml}</ul>
    </div>
    <div class="card">
      <h2 style="margin-top:0">Frequently Asked Questions</h2>
      ${faqsHtml}
    </div>
    <div class="cta-box">
      <div>
        <strong style="font-size:16px">${escapeHtml(dossierTitle)}</strong><br>
        <span style="font-size:13px;color:#cbd5e1">${escapeHtml(dossierSub)}</span>
      </div>
      <a class="btn" href="/dossier-request?ref=${encodeURIComponent(trap.slug)}">Request Dossier</a>
    </div>
    <div class="card">
      <h2 style="margin-top:0">Primary Sources</h2>
      <ul>${sourcesHtml}</ul>
      <p style="font-size:13.5px;margin-top:12px"><strong>Related tools:</strong> ${relatedHtml}</p>
    </div>`;

  return renderShell(trap.host, trap.title, trap.metaDescription, canonicalUrl, mdUrl, faqJsonLd, body);
}

function renderTrapIndexMarkdown(host: "fips" | "codes", traps: readonly TrapGuide[], origin: string): string {
  const lines = [
    `# ${host === "fips" ? "Enterprise Compliance Trap Guides" : "Building Code & Permitting Trap Guides"}`,
    "",
    ...traps.flatMap((t) => [
      `## [${t.shortTitle}](${origin}/traps/${t.slug})`,
      t.metaDescription,
      `- Markdown: ${origin}/traps/${t.slug}.md`,
      "",
    ]),
  ];
  return lines.join("\n");
}

function renderTrapDetailMarkdown(trap: TrapGuide, origin: string): string {
  const lines: string[] = [
    `# ${trap.title}`,
    "",
    `- **Category:** ${trap.category}`,
    `- **Verified:** ${trap.verifiedAt}`,
    `- **Canonical URL:** ${origin}/traps/${trap.slug}`,
    "",
    "## Direct Answer",
    "",
    trap.atomicAnswer,
    "",
    `## ${trap.comparisonCaption}`,
    "",
    `| ${trap.comparisonHeaders.join(" | ")} |`,
    `| --- | --- | --- | --- |`,
    ...trap.comparisonRows.map(
      (r) => `| ${r.entity} | ${r.claim_or_status} | ${r.verdict} | ${r.detail} |`
    ),
    "",
  ];
  for (const s of trap.sections) {
    lines.push(`## ${s.heading}`, "");
    for (const p of s.paragraphs) lines.push(p, "");
    if (s.bullets) {
      for (const b of s.bullets) lines.push(`- ${b}`);
      lines.push("");
    }
  }
  lines.push("## Verification Checklist", "");
  for (const c of trap.checklist) lines.push(`- ${c}`);
  lines.push("", "## FAQ", "");
  for (const f of trap.faqs) {
    lines.push(`### ${f.question}`, "", f.answer, "");
  }
  lines.push("## Primary Sources", "");
  for (const s of trap.sources) lines.push(`- [${s.label}](${s.url})`);
  lines.push("", `Dossier Request: ${origin}/dossier-request?ref=${trap.slug}`);
  return lines.join("\n");
}

function handleTrapRequestForHost(
  host: "fips" | "codes",
  traps: readonly TrapGuide[],
  bySlug: Map<string, TrapGuide>,
  request: Request,
  url: URL
): Response | null {
  const pathname = url.pathname.replace(/\/+$/, "") || "/";
  if (
    pathname !== "/traps" &&
    pathname !== "/traps.md" &&
    !pathname.startsWith("/traps/")
  ) {
    return null;
  }

  const isHead = request.method === "HEAD";
  if (request.method !== "GET" && !isHead) {
    return new Response(
      JSON.stringify({ error: "Method not allowed", allowed_methods: ["GET", "HEAD"] }),
      {
        status: 405,
        headers: buildHeaders("application/json; charset=utf-8", "no-store"),
      }
    );
  }

  const defaultOrigin = host === "fips" ? FIPS_ORIGIN_DEFAULT : CODES_ORIGIN_DEFAULT;
  const origin =
    url.hostname === "localhost" || url.hostname === "127.0.0.1"
      ? `${url.protocol}//${url.host}`
      : defaultOrigin;

  if (pathname === "/traps" || pathname === "/traps.md") {
    const isMdMirror = pathname.endsWith(".md");
    const routeCache = isMdMirror ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED;
    const fmt = isMdMirror ? "md" : preferredFormat(request, url);
    if (fmt === "md") {
      return new Response(isHead ? null : renderTrapIndexMarkdown(host, traps, origin), {
        status: 200,
        headers: buildHeaders("text/markdown; charset=utf-8", routeCache),
      });
    }
    if (fmt === "json") {
      return new Response(
        isHead ? null : JSON.stringify({ host, verified_at: "2026-12-23", traps }, null, 2),
        {
          status: 200,
          headers: buildHeaders("application/json; charset=utf-8", routeCache),
        }
      );
    }
    return new Response(isHead ? null : renderTrapIndexHtml(host, traps, origin), {
      status: 200,
      headers: buildHeaders("text/html; charset=utf-8", routeCache),
    });
  }

  const rest = pathname.slice("/traps/".length);
  const isMdMirror = rest.endsWith(".md");
  const slug = isMdMirror ? rest.slice(0, -3) : rest;
  const trap = bySlug.get(slug);

  if (!trap) {
    const suggestions = traps.map((t) => `/traps/${t.slug}`);
    if (preferredFormat(request, url) === "json") {
      return new Response(
        isHead
          ? null
          : JSON.stringify({
              error: "Trap guide not found",
              slug,
              did_you_mean: suggestions,
              retry_url: `${origin}/traps`,
            }),
        {
          status: 404,
          headers: buildHeaders("application/json; charset=utf-8", "no-store", {
            "X-Robots-Tag": "noindex, nofollow",
          }),
        }
      );
    }
    const body = `<div class="card">
      <h1>404 — Trap Guide Not Found</h1>
      <p>No compliance trap guide matched <code>${escapeHtml(pathname)}</code>.</p>
      <ul>${traps.map((t) => `<li><a href="/traps/${escapeHtml(t.slug)}">${escapeHtml(t.title)}</a></li>`).join("")}</ul>
    </div>`;
    return new Response(
      isHead
        ? null
        : renderShell(
            host,
            "404 Trap Guide Not Found",
            "Requested trap guide does not exist.",
            `${origin}/traps`,
            null,
            null,
            body,
            "noindex, nofollow"
          ),
      {
        status: 404,
        headers: buildHeaders("text/html; charset=utf-8", "no-store", {
          "X-Robots-Tag": "noindex, nofollow",
        }),
      }
    );
  }

  const fmt = isMdMirror ? "md" : preferredFormat(request, url);
  const detailCache = isMdMirror ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED;
  if (fmt === "md") {
    return new Response(isHead ? null : renderTrapDetailMarkdown(trap, origin), {
      status: 200,
      headers: buildHeaders("text/markdown; charset=utf-8", detailCache),
    });
  }
  if (fmt === "json") {
    return new Response(isHead ? null : JSON.stringify(trap, null, 2), {
      status: 200,
      headers: buildHeaders("application/json; charset=utf-8", detailCache),
    });
  }
  return new Response(isHead ? null : renderTrapDetailHtml(trap, origin), {
    status: 200,
    headers: buildHeaders("text/html; charset=utf-8", detailCache),
  });
}

export function handleFipsTrapRequest(request: Request, url: URL): Response | null {
  return handleTrapRequestForHost("fips", FIPS_TRAPS, FIPS_BY_SLUG, request, url);
}

export function handleCodesTrapRequest(request: Request, url: URL): Response | null {
  return handleTrapRequestForHost("codes", CODES_TRAPS, CODES_BY_SLUG, request, url);
}
