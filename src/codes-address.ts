import buildingCodesData from "../data/building-codes.json";
import {
  CACHE_CONTROL_NEGOTIATED,
  CACHE_CONTROL_PUBLIC,
  escapeHtml,
  pickAllowedFields,
  securityHeaders,
} from "./security";
import { createAttestation, getCachedDatasetSha256 } from "./attestation";

export const CENSUS_GEOCODER_BASE_URL =
  "https://geocoding.geo.census.gov/geocoder/geographies/onelineaddress";

export const FEMA_BCAT_FEATURESERVER_QUERY_URL =
  "https://services.arcgis.com/DN2fPfpggEPlLhP6/arcgis/rest/services/FEMA_BCAT_Government_Jurisdictions/FeatureServer/0/query";

const FEMA_BCAT_PORTAL_URL =
  "https://www.fema.gov/emergency-managers/risk-management/building-science/bcat";

const FEMA_BCAT_TIMEOUT_MS = 3500;
const CENSUS_GEOCODER_TIMEOUT_MS = 5000;
const EDGE_CACHE_TTL_SECONDS = 604800; // 7 days ($0 cost via caches.default)
const FALLBACK_CACHE_TTL_SECONDS = 60;
const USER_AGENT = "SpecVerify-Codes-Oracle/1.0 (+https://codes.specverify.dev)";
const DEFAULT_ORIGIN = "https://codes.specverify.dev";

const FEMA_BCAT_OUT_FIELDS = [
  "Place",
  "County",
  "State",
  "State_abbr",
  "Data_Currency",
  "Building_Code",
  "Res_Code",
  "Existing_Building_Code",
  "WUI_Building_Code",
  "Combined_Hazard_Code",
  "BRIC_Code",
  "Hazard_Risk",
  "Hurricane_Risk",
  "Hurricane_Code",
  "Flood_Risk",
  "Flood_Code",
  "Seismic_Risk",
  "Seismic_Code",
  "Tornado_Risk",
  "Tornado_Code",
  "Wind_Risk",
  "Wind_Code",
  "WUI_Risk",
  "WUI_Code",
  "National_Flood_Insurance_Progra",
  "National_Flood_Insurance_Prog_1",
  "Community_Rating_System_Status",
  "Local_Code_Weakening_Note",
  "Adoption_Notes",
  "Flood_Hazard_Notes",
  "Hurricane_Wind_Notes",
  "Tornado_Hazard_Notes",
  "Seismic_Hazard_Notes",
  "Damaging_Wind_Notes",
  "State_Building_Code_Link_1",
  "State_Building_Code_Link_2",
  "State_Building_Code_Link_3",
  "Pop_2020",
  "FEMA_Region",
].join(",");

export type AddressProjectType =
  | "residential_solar"
  | "commercial_ti"
  | "adu"
  | "ev_charger"
  | "heat_pump";

export type ResolutionTier =
  | "curated_city"
  | "fema_bcat_jurisdiction"
  | "state_baseline";

export type FemaBcatStatus =
  | "matched"
  | "no_match"
  | "timeout"
  | "error"
  | "skipped";

export interface GeocoderMatch {
  input_address: string;
  matched_address: string;
  lat: number;
  lon: number;
  state_abbr: string;
  state_name: string;
  state_fips: string;
  county_name: string | null;
  county_fips: string | null;
  place_name: string | null;
  place_basename: string | null;
  place_geoid: string | null;
  place_type: "incorporated_place" | "cdp" | "county_subdivision" | "unincorporated";
}

export interface FemaBcatRawAttributes {
  Place: string | null;
  County: string | null;
  State: string | null;
  State_abbr: string | null;
  Data_Currency: number | null;
  Data_Currency_ISO: string | null;
  Building_Code: string | null;
  Res_Code: string | null;
  Existing_Building_Code: string | null;
  WUI_Building_Code: string | null;
  Combined_Hazard_Code: string | null;
  BRIC_Code: string | null;
  Hazard_Risk: string | null;
  Hurricane_Risk: string | null;
  Hurricane_Code: string | null;
  Flood_Risk: string | null;
  Flood_Code: string | null;
  Seismic_Risk: string | null;
  Seismic_Code: string | null;
  Tornado_Risk: string | null;
  Tornado_Code: string | null;
  Wind_Risk: string | null;
  Wind_Code: string | null;
  WUI_Risk: string | null;
  WUI_Code: string | null;
  NFIP_Community_ID: string | null;
  NFIP_State_URL: string | null;
  CRS_Status_URL: string | null;
  Local_Code_Weakening_Note: string | null;
  Adoption_Notes: string | null;
  Flood_Hazard_Notes: string | null;
  Hurricane_Wind_Notes: string | null;
  Tornado_Hazard_Notes: string | null;
  Seismic_Hazard_Notes: string | null;
  Damaging_Wind_Notes: string | null;
  State_Building_Code_Link_1: string | null;
  State_Building_Code_Link_2: string | null;
  State_Building_Code_Link_3: string | null;
  Pop_2020: number | null;
  FEMA_Region: string | null;
}

export interface HazardProfile {
  combined_code: string | null;
  combined_label: string;
  bric_code: string | null;
  hurricane: { high_risk: boolean | null; code: string | null };
  flood: { high_risk: boolean | null; code: string | null };
  seismic: { high_risk: boolean | null; code: string | null };
  tornado: { high_risk: boolean | null; code: string | null };
  damaging_wind: { high_risk: boolean | null; code: string | null };
  wui: { high_risk: boolean | null; code: string | null };
  nfip_cid: string | null;
}

export interface AddressCodeEditionBlock {
  ibc: string;
  irc: string;
  iecc: string;
  ashrae_90_1: string;
  nec: string;
  iebc: string | null;
  wui: string | null;
}

export interface AddressResolutionSuccess {
  ok: true;
  resolution_tier: ResolutionTier;
  jurisdiction: string;
  state: string;
  county: string | null;
  city_slug: string | null;
  ahj_name: string;
  ahj_url: string;
  project_type: AddressProjectType | null;
  project_label: string | null;
  codes: AddressCodeEditionBlock;
  solarapp_eligible: boolean | "pilot" | "verify_local_ahj";
  solar_portal_note: string;
  upcoming_transition: string | null;
  amendment_traps: string[];
  disqualified_with_reason: string[];
  hazard_profile: HazardProfile | null;
  fema_bcat_status: FemaBcatStatus;
  fema_bcat_raw: FemaBcatRawAttributes | null;
  bcat_divergence_note: string | null;
  geocoder_match: GeocoderMatch;
  source_urls: string[];
  verified_at: string;
  resolved_at: string;
  canonical_url: string;
  city_profile_url: string | null;
  state_profile_url: string;
}

export interface AddressResolutionFailure {
  ok: false;
  error_code:
    | "invalid_address"
    | "invalid_project_type"
    | "address_not_matched"
    | "geocoder_timeout"
    | "geocoder_error";
  error: string;
  input_address: string;
  valid_project_types?: string[];
  example_addresses: string[];
  did_you_mean?: string[];
  retry_url: string;
  verified_at: string;
  source_urls: string[];
}

export type AddressResolutionResult =
  | AddressResolutionSuccess
  | AddressResolutionFailure;

interface CityCodeRecord {
  slug: string;
  city: string;
  state: string;
  county: string;
  ahj_name: string;
  ahj_url: string;
  ibc_edition: string;
  irc_edition: string;
  iecc_edition: string;
  ashrae_90_1_edition: string;
  nec_edition: string;
  solarapp_adopted: boolean | "pilot";
  solar_portal_note: string;
  upcoming_transition: string | null;
  amendment_tags: string[];
  key_local_amendments: string[];
  source_urls: string[];
  verified_at: string;
}

interface StateBaselineRecord {
  name: string;
  ibc: string;
  irc: string;
  iecc: string;
  nec: string;
  fema_tier: string;
  source_url: string;
}

interface BuildingCodesDataset {
  metadata: {
    verified_at: string;
    primary_sources: string[];
  };
  cities: CityCodeRecord[];
  state_baselines: Record<string, StateBaselineRecord>;
}

const DATA = buildingCodesData as unknown as BuildingCodesDataset;
const CITIES: CityCodeRecord[] = DATA.cities;
const STATE_BASELINES: Record<string, StateBaselineRecord> = DATA.state_baselines;
const VERIFIED_AT = DATA.metadata.verified_at;

const CITY_BY_SLUG = new Map<string, CityCodeRecord>();
for (const c of CITIES) {
  CITY_BY_SLUG.set(c.slug, c);
}

const PROJECT_TYPES: AddressProjectType[] = [
  "residential_solar",
  "commercial_ti",
  "adu",
  "ev_charger",
  "heat_pump",
];

const PROJECT_TYPE_LABELS: Record<AddressProjectType, string> = {
  residential_solar: "Residential Solar PV & Storage",
  commercial_ti: "Commercial Tenant Improvement (TI)",
  adu: "Accessory Dwelling Unit (ADU)",
  ev_charger: "EV Charger Installation",
  heat_pump: "Heat Pump / Electrification Retrofit",
};

const PROJECT_TYPE_ALIASES: Record<string, AddressProjectType> = {
  residential_solar: "residential_solar",
  solar: "residential_solar",
  pv: "residential_solar",
  commercial_ti: "commercial_ti",
  commercial: "commercial_ti",
  ti: "commercial_ti",
  adu: "adu",
  ev_charger: "ev_charger",
  ev: "ev_charger",
  heat_pump: "heat_pump",
  heatpump: "heat_pump",
  hvac: "heat_pump",
};

const ADDRESS_PARAM_ALIASES: Record<string, string> = {
  q: "q",
  address: "q",
  addr: "q",
  street: "q",
  project: "project",
  project_type: "project",
  type: "project",
  scope: "project",
  format: "format",
  fields: "fields",
};

const VALID_ADDRESS_PARAMS = ["q", "project", "format", "fields"];

const ADDRESS_RESPONSE_FIELDS = new Set<string>([
  "ok",
  "resolution_tier",
  "jurisdiction",
  "state",
  "county",
  "city_slug",
  "ahj_name",
  "ahj_url",
  "project_type",
  "project_label",
  "codes",
  "solarapp_eligible",
  "solar_portal_note",
  "upcoming_transition",
  "amendment_traps",
  "disqualified_with_reason",
  "hazard_profile",
  "fema_bcat_status",
  "fema_bcat_raw",
  "bcat_divergence_note",
  "geocoder_match",
  "source_urls",
  "verified_at",
  "resolved_at",
  "canonical_url",
  "city_profile_url",
  "state_profile_url",
  "attestation",
]);

const EXAMPLE_ADDRESSES = [
  "111 NW 1st St, Miami, FL 33128",
  "150 N Capitol Blvd, Boise, ID 83702",
  "1600 Amphitheatre Pkwy, Mountain View, CA 94043",
];

// Only true consolidated city-counties or county-wide unified code jurisdictions match by county FIPS.
// Regular cities in shared counties (e.g., Mountain View vs. San Jose in Santa Clara County 06085)
// MUST match strictly by incorporated place name so non-top-25 cities are never misclassified.
const COUNTY_FIPS_TO_CURATED_SLUG: Record<string, string> = {
  "12086": "miami-dade", // Miami-Dade County (unified HVHZ FBC jurisdiction)
  "36005": "new-york-city", // Bronx County
  "36047": "new-york-city", // Kings County (Brooklyn)
  "36061": "new-york-city", // New York County (Manhattan)
  "36081": "new-york-city", // Queens County
  "36085": "new-york-city", // Richmond County (Staten Island)
  "06075": "san-francisco", // City and County of San Francisco
  "42101": "philadelphia", // City and County of Philadelphia
  "08031": "denver", // City and County of Denver
  "11001": "washington-dc", // District of Columbia
};

const STATE_PLACE_TO_CURATED_SLUG: Record<string, string> = {
  "NY:new york": "new-york-city",
  "NY:manhattan": "new-york-city",
  "NY:brooklyn": "new-york-city",
  "NY:queens": "new-york-city",
  "NY:bronx": "new-york-city",
  "NY:staten island": "new-york-city",
  "CA:los angeles": "los-angeles",
  "CA:san francisco": "san-francisco",
  "CA:san diego": "san-diego",
  "CA:san jose": "san-jose",
  "CA:sacramento": "sacramento",
  "IL:chicago": "chicago",
  "TX:houston": "houston",
  "TX:austin": "austin",
  "TX:dallas": "dallas",
  "TX:san antonio": "san-antonio",
  "AZ:phoenix": "phoenix",
  "PA:philadelphia": "philadelphia",
  "WA:seattle": "seattle",
  "CO:denver": "denver",
  "MA:boston": "boston",
  "FL:miami": "miami-dade",
  "GA:atlanta": "atlanta",
  "OR:portland": "portland",
  "MN:minneapolis": "minneapolis",
  "DC:washington": "washington-dc",
  "NV:las vegas": "las-vegas",
  "TN:nashville": "nashville",
  "TN:nashville-davidson": "nashville",
  "TN:nashville-davidson metropolitan government": "nashville",
  "NC:charlotte": "charlotte",
  "UT:salt lake city": "salt-lake-city",
};

function cleanStr(val: unknown): string | null {
  if (typeof val !== "string") return null;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function cleanNum(val: unknown): number | null {
  return typeof val === "number" && Number.isFinite(val) ? val : null;
}

const GA_DCA_LIVE_CODES_URL =
  "https://dca.georgia.gov/community-assistance/construction-codes/current-state-minimum-codes-construction";
const CO_OSA_LIVE_CODES_URL = "https://osa.colorado.gov/building-codes";

interface FemaBcatLagOverride {
  id: string;
  jurisdiction: string;
  ahj_name: string;
  ahj_url: string;
  codes: {
    ibc: string;
    irc: string;
    iecc: string;
    ashrae_90_1: string;
    nec: string;
    iebc: string | null;
    wui: string | null;
  };
  verified_at: string;
  divergence_summary: string;
  extra_traps: string[];
  source_urls: string[];
}

function sanitizeUpstreamSourceUrl(val: unknown): string | null {
  const safe = safeHttpUrl(val);
  if (!safe) return null;
  try {
    const parsed = new URL(safe);
    const host = parsed.hostname.toLowerCase();
    // Georgia migrated dca.ga.gov -> dca.georgia.gov; legacy FEMA BCAT links fail TLS/404.
    if (host === "dca.ga.gov" || host.endsWith(".dca.ga.gov")) {
      return GA_DCA_LIVE_CODES_URL;
    }
    // Legacy Colorado Drupal redirect URL in FEMA BCAT -> canonical OSA building codes page.
    if (
      (host === "colorado.gov" || host === "www.colorado.gov") &&
      parsed.pathname.toLowerCase().startsWith("/pacific/osa/bldgcodes")
    ) {
      return CO_OSA_LIVE_CODES_URL;
    }
    return safe;
  } catch {
    return safe;
  }
}

function matchFemaBcatLagOverride(
  geo: GeocoderMatch
): FemaBcatLagOverride | null {
  // Unincorporated Jefferson County, CO (strictly unincorporated parcels/CDPs — never incorporated cities like Lakewood/Arvada/Golden/Littleton)
  if (
    geo.state_abbr === "CO" &&
    geo.county_fips === "08059" &&
    geo.place_type !== "incorporated_place"
  ) {
    return {
      id: "co-jefferson-county-uninc-2024",
      jurisdiction: "Unincorporated Jefferson County, CO",
      ahj_name:
        "Jefferson County Building Safety Division (Unincorporated Jefferson County, CO)",
      ahj_url: "https://www.jeffco.us/2055/Adopted-Building-Codes",
      codes: {
        ibc: "2024 IBC (eff. July 1, 2026; w/ 2024 JeffCo Commercial Supplement)",
        irc: "2024 IRC (eff. July 1, 2026; w/ 2024 JeffCo Residential Supplement)",
        iecc: "2024 IECC + 2024 CO Model Electric Ready & Solar Ready Code (eff. July 1, 2026)",
        ashrae_90_1: "ASHRAE 90.1-2022 (via 2024 IECC)",
        nec: "2026 NEC (eff. Aug 1, 2026)",
        iebc: "2024 IEBC (eff. July 1, 2026)",
        wui: "2024 IWUIC / JeffCo Wildfire Resiliency Regulations (eff. July 1, 2026)",
      },
      verified_at: "2026-12-29",
      divergence_summary:
        "Primary-source override active: Jefferson County Board of County Commissioners approved the 2024 I-Codes (IBC/IRC/IECC/IEBC/IMC/IPC/IFGC + 2024 CO Model Electric Ready & Solar Ready Code) on Mar 31, 2026 and updated Wildfire Regulations on Mar 10, 2026, effective July 1, 2026 (2026 NEC effective Aug 1, 2026), superseding FEMA BCAT's lagging 2018 IBC/IRC entry.",
      extra_traps: [
        "VERIFIED 2024 CODE OVERRIDE (EFF. JULY 1, 2026): Unincorporated Jefferson County enforces 2024 IBC/IRC/IECC/IEBC/IMC/IPC/IFGC + 2024 State Model Electric Ready & Solar Ready Code for permits applied on or after July 1, 2026, and 2026 NEC effective Aug 1, 2026 (per jeffco.us/2055/Adopted-Building-Codes).",
        "WILDFIRE RESILIENCY: Updated Jefferson County Wildfire Resiliency Regulations (approved Mar 10, 2026) apply to permits filed on or after July 1, 2026; coordinate early with the local Fire Protection District.",
        "UNINCORPORATED BOUNDARY CHECK: Mailing addresses using Littleton, Golden, Arvada, or Lakewood ZIPs inside unincorporated JeffCo (e.g., Columbine CDP, Ken Caryl CDP, Evergreen CDP) follow Jefferson County Building Safety, not the mailing-city municipality.",
      ],
      source_urls: [
        "https://www.jeffco.us/2055/Adopted-Building-Codes",
        "https://www.jeffco.us/2053/Building-Codes",
        CO_OSA_LIVE_CODES_URL,
        "https://www.energycodes.gov/status/states/colorado",
      ],
    };
  }

  // Incorporated Town of Castle Rock, CO (Douglas County, Census Place GEOID 0812415)
  if (
    geo.state_abbr === "CO" &&
    (geo.place_geoid === "0812415" ||
      (geo.place_type === "incorporated_place" &&
        normalizePlaceName(geo.place_basename ?? geo.place_name) === "castle rock"))
  ) {
    return {
      id: "co-castle-rock-2024",
      jurisdiction: "Castle Rock, CO",
      ahj_name:
        "Town of Castle Rock Development Services — Building Division (Douglas County, CO)",
      ahj_url: CO_OSA_LIVE_CODES_URL,
      codes: {
        ibc: "2024 IBC (Ord. 2026-017, eff. June 30, 2026)",
        irc: "2024 IRC (Ord. 2026-017, eff. June 30, 2026)",
        iecc: "2021 IECC + 2023 CO Model Electric-Ready & Solar-Ready Code (Ord. 2026-017)",
        ashrae_90_1: "ASHRAE 90.1-2019 (via 2021 IECC)",
        nec: "2026 NEC (Ord. 2026-017, eff. June 30, 2026)",
        iebc: "2024 IEBC (Ord. 2026-017, eff. June 30, 2026)",
        wui: "2025 Colorado Wildfire Resiliency Code (eff. July 1, 2026)",
      },
      verified_at: "2026-12-29",
      divergence_summary:
        "Primary-source override active: Town of Castle Rock Ordinance No. 2026-017 amended Title 15 (Articles 1 & 2) to adopt the 2024 IBC/IRC/IPC/IMC/IFGC/IFC/IEBC/ISPSC, 2026 NEC, and 2021 IECC + 2023 CO Model Electric-Ready & Solar-Ready Code effective June 30, 2026 (2025 Colorado Wildfire Resiliency Code effective July 1, 2026), superseding FEMA BCAT's lagging 2018 IBC/IRC/IEBC entry.",
      extra_traps: [
        "VERIFIED 2024 CODE OVERRIDE (ORD. 2026-017, EFF. JUNE 30, 2026): Town of Castle Rock enforces 2024 IBC/IRC/IEBC/IPC/IMC/IFGC/IFC, 2026 NEC, and 2021 IECC + 2023 CO Model Electric-Ready & Solar-Ready Code under Title 15 (Town portal: crgov.com/2178/Adopted-Building-Codes).",
        "WILDFIRE RESILIENCY: 2025 Colorado Wildfire Resiliency Code took effect July 1, 2026 alongside Castle Rock's updated building code suite.",
        "HOME-RULE MUNICIPAL AHJ: Incorporated Town of Castle Rock issues its own building permits and local amendments independently from Unincorporated Douglas County.",
      ],
      source_urls: [
        CO_OSA_LIVE_CODES_URL,
        "https://leg.colorado.gov/bills/hb22-1362",
        "https://dfpc.colorado.gov/sections/wildfire-resiliency-code-board",
        "https://www.energycodes.gov/status/states/colorado",
        "https://www.crgov.com/2178/Adopted-Building-Codes",
      ],
    };
  }

  return null;
}

function safeHttpUrl(val: unknown): string | null {
  const s = cleanStr(val);
  if (!s) return null;
  try {
    const parsed = new URL(s);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function normalizePlaceName(name: string | null | undefined): string {
  if (!name) return "";
  return name
    .trim()
    .toLowerCase()
    .replace(/\s+(city|town|village|borough|municipality)$/i, "")
    .replace(/\s*\(balance\)\s*$/i, "")
    .replace(/\s+/g, " ")
    .trim();
}

function matchCuratedCity(
  geo: GeocoderMatch,
  bcatPlace: string | null
): CityCodeRecord | null {
  if (geo.county_fips && Object.hasOwn(COUNTY_FIPS_TO_CURATED_SLUG, geo.county_fips)) {
    const slug = COUNTY_FIPS_TO_CURATED_SLUG[geo.county_fips];
    if (slug) return CITY_BY_SLUG.get(slug) ?? null;
  }

  const candidates = [geo.place_basename, geo.place_name, bcatPlace];
  for (const cand of candidates) {
    const norm = normalizePlaceName(cand);
    if (!norm) continue;
    const key = `${geo.state_abbr}:${norm}`;
    if (Object.hasOwn(STATE_PLACE_TO_CURATED_SLUG, key)) {
      const slug = STATE_PLACE_TO_CURATED_SLUG[key];
      if (slug) return CITY_BY_SLUG.get(slug) ?? null;
    }
  }
  return null;
}

function levenshtein(a: string, b: string): number {
  const sa = a.slice(0, 100);
  const sb = b.slice(0, 100);
  const m = sa.length;
  const n = sb.length;
  const dp: number[] = new Array((m + 1) * (n + 1)).fill(0);
  const idx = (i: number, j: number) => i * (n + 1) + j;
  for (let i = 0; i <= m; i++) dp[idx(i, 0)] = i;
  for (let j = 0; j <= n; j++) dp[idx(0, j)] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = sa[i - 1] === sb[j - 1] ? 0 : 1;
      const del = (dp[idx(i - 1, j)] ?? 0) + 1;
      const ins = (dp[idx(i, j - 1)] ?? 0) + 1;
      const sub = (dp[idx(i - 1, j - 1)] ?? 0) + cost;
      dp[idx(i, j)] = Math.min(del, ins, sub);
    }
  }
  return dp[idx(m, n)] ?? Math.max(m, n);
}

function suggestClosest(input: string, candidates: string[], limit = 3): string[] {
  const q = input.trim().toLowerCase();
  return [...candidates]
    .sort((a, b) => levenshtein(q, a) - levenshtein(q, b))
    .slice(0, limit);
}

function normalizeProjectType(
  raw: string | null | undefined
): { ok: true; value: AddressProjectType | null } | { ok: false; raw: string } {
  if (!raw || raw.trim() === "") return { ok: true, value: null };
  const key = raw
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, "_");
  if (Object.hasOwn(PROJECT_TYPE_ALIASES, key)) {
    return { ok: true, value: PROJECT_TYPE_ALIASES[key] ?? null };
  }
  return { ok: false, raw: raw.trim().slice(0, 80) };
}

function parseBoolFlag(val: string | null): boolean | null {
  if (val === "T") return true;
  if (val === "F") return false;
  return null;
}

function describeCombinedHazardCode(code: string | null): string {
  switch (code) {
    case "2":
      return "2 — Hazard-resistant modern model code (FEMA higher-tier)";
    case "1":
      return "1 — Partially aligned / older edition or local weakening noted";
    case "0":
      return "0 — No adopted hazard-resistant building code tracked";
    case "NA":
      return "NA — Not classified as high-risk for tracked FEMA hazards";
    default:
      return code ? `${code} (FEMA BCAT code)` : "Unknown";
  }
}

function buildHazardProfile(raw: FemaBcatRawAttributes): HazardProfile {
  return {
    combined_code: raw.Combined_Hazard_Code,
    combined_label: describeCombinedHazardCode(raw.Combined_Hazard_Code),
    bric_code: raw.BRIC_Code,
    hurricane: { high_risk: parseBoolFlag(raw.Hurricane_Risk), code: raw.Hurricane_Code },
    flood: { high_risk: parseBoolFlag(raw.Flood_Risk), code: raw.Flood_Code },
    seismic: { high_risk: parseBoolFlag(raw.Seismic_Risk), code: raw.Seismic_Code },
    tornado: { high_risk: parseBoolFlag(raw.Tornado_Risk), code: raw.Tornado_Code },
    damaging_wind: { high_risk: parseBoolFlag(raw.Wind_Risk), code: raw.Wind_Code },
    wui: { high_risk: parseBoolFlag(raw.WUI_Risk), code: raw.WUI_Code },
    nfip_cid:
      raw.NFIP_Community_ID && raw.NFIP_Community_ID.toLowerCase() !== "not participating"
        ? raw.NFIP_Community_ID
        : raw.NFIP_Community_ID,
  };
}

function isTimeoutError(err: unknown): boolean {
  if (!err || typeof err !== "object") return false;
  const name = (err as { name?: unknown }).name;
  return name === "TimeoutError" || name === "AbortError";
}

async function fetchCensusGeocode(
  address: string
): Promise<
  | { ok: true; match: GeocoderMatch }
  | { ok: false; reason: "no_match" | "timeout" | "error"; detail?: string }
> {
  const url = `${CENSUS_GEOCODER_BASE_URL}?address=${encodeURIComponent(
    address
  )}&benchmark=Public_AR_Current&vintage=Current_Current&format=json`;

  let resp: Response;
  try {
    resp = await fetch(url, {
      headers: { Accept: "application/json", "User-Agent": USER_AGENT },
      signal: AbortSignal.timeout(CENSUS_GEOCODER_TIMEOUT_MS),
    });
  } catch (err) {
    return {
      ok: false,
      reason: isTimeoutError(err) ? "timeout" : "error",
      detail: err instanceof Error ? err.message : "Network error",
    };
  }

  if (!resp.ok) {
    return { ok: false, reason: "error", detail: `HTTP ${resp.status}` };
  }

  let payload: unknown;
  try {
    payload = await resp.json();
  } catch {
    return { ok: false, reason: "error", detail: "Invalid JSON from Census Geocoder" };
  }

  const matches = (
    payload as {
      result?: {
        addressMatches?: Array<{
          matchedAddress?: string;
          coordinates?: { x?: number; y?: number };
          geographies?: Record<string, Array<Record<string, unknown>>>;
        }>;
      };
    }
  )?.result?.addressMatches;

  const first = Array.isArray(matches) ? matches[0] : undefined;
  if (
    !first ||
    typeof first.coordinates?.x !== "number" ||
    typeof first.coordinates?.y !== "number"
  ) {
    return { ok: false, reason: "no_match" };
  }

  const geos = first.geographies ?? {};
  const stateObj = geos["States"]?.[0];
  const countyObj = geos["Counties"]?.[0];
  const incPlaceObj = geos["Incorporated Places"]?.[0];
  const cdpObj = geos["Census Designated Places"]?.[0];
  const couSubObj = geos["County Subdivisions"]?.[0];

  const stateAbbr = cleanStr(stateObj?.["STUSAB"])?.toUpperCase() ?? "";
  const stateName = cleanStr(stateObj?.["NAME"]) ?? stateAbbr;
  const stateFips = cleanStr(stateObj?.["STATE"]) ?? cleanStr(stateObj?.["GEOID"]) ?? "";

  if (!stateAbbr) {
    return { ok: false, reason: "no_match" };
  }

  let placeObj: Record<string, unknown> | undefined;
  let placeType: GeocoderMatch["place_type"] = "unincorporated";
  if (incPlaceObj) {
    placeObj = incPlaceObj;
    placeType = "incorporated_place";
  } else if (cdpObj) {
    placeObj = cdpObj;
    placeType = "cdp";
  } else if (couSubObj) {
    placeObj = couSubObj;
    placeType = "county_subdivision";
  }

  return {
    ok: true,
    match: {
      input_address: address,
      matched_address: cleanStr(first.matchedAddress) ?? address,
      lat: first.coordinates.y,
      lon: first.coordinates.x,
      state_abbr: stateAbbr,
      state_name: stateName,
      state_fips: stateFips,
      county_name: cleanStr(countyObj?.["NAME"]),
      county_fips: cleanStr(countyObj?.["GEOID"]),
      place_name: cleanStr(placeObj?.["NAME"]),
      place_basename: cleanStr(placeObj?.["BASENAME"]),
      place_geoid: cleanStr(placeObj?.["GEOID"]),
      place_type: placeType,
    },
  };
}

async function fetchFemaBcat(
  lon: number,
  lat: number
): Promise<{ status: FemaBcatStatus; raw: FemaBcatRawAttributes | null }> {
  const params = new URLSearchParams({
    geometry: `${lon},${lat}`,
    geometryType: "esriGeometryPoint",
    inSR: "4326",
    spatialRel: "esriSpatialRelIntersects",
    outFields: FEMA_BCAT_OUT_FIELDS,
    returnGeometry: "false",
    f: "json",
  });

  let resp: Response;
  try {
    resp = await fetch(`${FEMA_BCAT_FEATURESERVER_QUERY_URL}?${params.toString()}`, {
      headers: { Accept: "application/json", "User-Agent": USER_AGENT },
      signal: AbortSignal.timeout(FEMA_BCAT_TIMEOUT_MS),
    });
  } catch (err) {
    return { status: isTimeoutError(err) ? "timeout" : "error", raw: null };
  }

  if (!resp.ok) {
    return { status: "error", raw: null };
  }

  let data: unknown;
  try {
    data = await resp.json();
  } catch {
    return { status: "error", raw: null };
  }

  const parsed = data as {
    error?: unknown;
    features?: Array<{ attributes?: Record<string, unknown> }>;
  };

  if (parsed.error || !Array.isArray(parsed.features) || parsed.features.length === 0) {
    return { status: parsed.error ? "error" : "no_match", raw: null };
  }

  const attrs = parsed.features[0]?.attributes;
  if (!attrs || typeof attrs !== "object") {
    return { status: "no_match", raw: null };
  }

  const currencyMs = cleanNum(attrs["Data_Currency"]);
  const currencyIso =
    currencyMs !== null ? new Date(currencyMs).toISOString().slice(0, 10) : null;

  return {
    status: "matched",
    raw: {
      Place: cleanStr(attrs["Place"]),
      County: cleanStr(attrs["County"]),
      State: cleanStr(attrs["State"]),
      State_abbr: cleanStr(attrs["State_abbr"]),
      Data_Currency: currencyMs,
      Data_Currency_ISO: currencyIso,
      Building_Code: cleanStr(attrs["Building_Code"]),
      Res_Code: cleanStr(attrs["Res_Code"]),
      Existing_Building_Code: cleanStr(attrs["Existing_Building_Code"]),
      WUI_Building_Code: cleanStr(attrs["WUI_Building_Code"]),
      Combined_Hazard_Code: cleanStr(attrs["Combined_Hazard_Code"]),
      BRIC_Code: cleanStr(attrs["BRIC_Code"]),
      Hazard_Risk: cleanStr(attrs["Hazard_Risk"]),
      Hurricane_Risk: cleanStr(attrs["Hurricane_Risk"]),
      Hurricane_Code: cleanStr(attrs["Hurricane_Code"]),
      Flood_Risk: cleanStr(attrs["Flood_Risk"]),
      Flood_Code: cleanStr(attrs["Flood_Code"]),
      Seismic_Risk: cleanStr(attrs["Seismic_Risk"]),
      Seismic_Code: cleanStr(attrs["Seismic_Code"]),
      Tornado_Risk: cleanStr(attrs["Tornado_Risk"]),
      Tornado_Code: cleanStr(attrs["Tornado_Code"]),
      Wind_Risk: cleanStr(attrs["Wind_Risk"]),
      Wind_Code: cleanStr(attrs["Wind_Code"]),
      WUI_Risk: cleanStr(attrs["WUI_Risk"]),
      WUI_Code: cleanStr(attrs["WUI_Code"]),
      NFIP_Community_ID: cleanStr(attrs["National_Flood_Insurance_Prog_1"]),
      NFIP_State_URL: safeHttpUrl(attrs["National_Flood_Insurance_Progra"]),
      CRS_Status_URL: safeHttpUrl(attrs["Community_Rating_System_Status"]),
      Local_Code_Weakening_Note: cleanStr(attrs["Local_Code_Weakening_Note"]),
      Adoption_Notes: cleanStr(attrs["Adoption_Notes"]),
      Flood_Hazard_Notes: cleanStr(attrs["Flood_Hazard_Notes"]),
      Hurricane_Wind_Notes: cleanStr(attrs["Hurricane_Wind_Notes"]),
      Tornado_Hazard_Notes: cleanStr(attrs["Tornado_Hazard_Notes"]),
      Seismic_Hazard_Notes: cleanStr(attrs["Seismic_Hazard_Notes"]),
      Damaging_Wind_Notes: cleanStr(attrs["Damaging_Wind_Notes"]),
      State_Building_Code_Link_1: sanitizeUpstreamSourceUrl(attrs["State_Building_Code_Link_1"]),
      State_Building_Code_Link_2: sanitizeUpstreamSourceUrl(attrs["State_Building_Code_Link_2"]),
      State_Building_Code_Link_3: sanitizeUpstreamSourceUrl(attrs["State_Building_Code_Link_3"]),
      Pop_2020: cleanNum(attrs["Pop_2020"]),
      FEMA_Region: cleanStr(attrs["FEMA_Region"]),
    },
  };
}

function dedupeSources(urls: Array<string | null | undefined>): string[] {
  const seen = new Set<string>();
  const govUrls: string[] = [];
  const otherUrls: string[] = [];
  for (const u of urls) {
    const safe = sanitizeUpstreamSourceUrl(u);
    if (!safe || seen.has(safe)) continue;
    seen.add(safe);
    try {
      const host = new URL(safe).hostname.toLowerCase();
      if (host.endsWith(".gov") || host.endsWith(".mil")) {
        govUrls.push(safe);
      } else {
        otherUrls.push(safe);
      }
    } catch {
      otherUrls.push(safe);
    }
  }
  return [...govUrls, ...otherUrls];
}

function extractModelCodeYear(edition: string | null | undefined): string | null {
  if (!edition) return null;
  const modelMatch = edition.match(/\b(20\d{2})\s+(?:IBC|IRC|IEBC)\b/i);
  if (modelMatch?.[1]) return modelMatch[1];
  const anyYear = edition.match(/\b(20\d{2})\b/);
  return anyYear?.[1] ?? null;
}

function isSafeAddressInput(trimmed: string): boolean {
  if (trimmed.length < 5 || trimmed.length > 200) return false;
  // Reject HTML/control-char probes before calling upstream federal geocoder
  if (/[<>\u0000-\u001f\u007f]/.test(trimmed)) return false;
  return true;
}

function buildCuratedTraps(
  city: CityCodeRecord,
  projectType: AddressProjectType | null
): { traps: string[]; disqualified: string[] } {
  const traps: string[] = [];
  const disqualified: string[] = [];
  const tags = new Set(city.amendment_tags);

  if (city.upcoming_transition) {
    traps.push(`TRANSITION ALERT: ${city.upcoming_transition}`);
  }

  if (projectType === "residential_solar") {
    if (city.solarapp_adopted === false) {
      disqualified.push(
        `SolarAPP+ instant automated permitting is NOT adopted by ${city.ahj_name}. ${city.solar_portal_note}`
      );
    } else if (city.solarapp_adopted === "pilot") {
      traps.push(
        "SolarAPP+ is in pilot scope only; verify address eligibility before quoting instant turnaround."
      );
    }
    if (tags.has("hvhz")) {
      disqualified.push(
        "Prescriptive/instant wind-load tables disqualified in HVHZ; PE-stamped 175+ mph uplift calculations and Miami-Dade NOA approvals mandatory."
      );
    }
    if (tags.has("emt_conduit")) {
      disqualified.push(
        "NM-B (Romex) / non-metallic residential PV branch runs prohibited inside Chicago Title 14E jurisdiction; EMT or rigid metal conduit required."
      );
    }
    if (tags.has("pe_stamp_solar")) {
      traps.push(
        "Requires licensed PE/RA structural/electrical stamped plans due to high-density roof access or rowhouse wind/dead-load rules."
      );
    }
    if (tags.has("title_24")) {
      traps.push(
        "2025 CA Title 24 Part 6 uses Long-Term System Cost (LSC); verify whether local utility is CPUC NEM 3.0 or municipal (LADWP/SMUD)."
      );
    }
  } else if (projectType === "commercial_ti") {
    if (tags.has("emt_conduit")) {
      disqualified.push(
        "MC/AC/NM shortcuts restricted under Chicago Title 14E; metal conduit (EMT/RMC/IMC) required for commercial TI wiring."
      );
    }
    if (tags.has("hvhz")) {
      traps.push(
        "HVHZ impact glazing, storefront assemblies, and exterior penetrations require Miami-Dade NOA / Florida Product Approval."
      );
    }
    if (city.state === "TX") {
      traps.push(
        "Commercial projects exceeding $50,000 require Texas Accessibility Standards (TAS) registration and inspection via TDLR."
      );
    }
    if (tags.has("electrification_mandate")) {
      traps.push(
        "Local electrification/carbon mandates restrict new fossil-fuel HVAC or trigger heat-pump replacement evaluations."
      );
    }
  } else if (projectType === "adu") {
    if (tags.has("custom_code")) {
      disqualified.push(
        "Standalone IRC is NOT adopted; ADU/small residential scope must comply with custom municipal Building Code provisions."
      );
    }
    if (tags.has("title_24")) {
      traps.push(
        "CA AB 130 (Oct 2025 – Jun 2031) freezes new local residential reach codes, while 2025 Title 24 statewide heat-pump baseline remains active."
      );
    }
  } else if (projectType === "ev_charger") {
    if (tags.has("emt_conduit")) {
      disqualified.push(
        "Non-metallic Romex/NM-B feeder runs disqualified under Chicago Title 14E; metal conduit required."
      );
    }
    if (city.nec_edition.includes("2014 NEC")) {
      disqualified.push(
        "Legacy 2014 NEC lacks modern EV/ESS Article 625/706 updates — verify AHJ written acceptance for dynamic load management."
      );
    }
    if (tags.has("ev_ready")) {
      traps.push(
        "Local EV-ready / CALGreen / Stretch Code mandates trigger conduit, panel capacity, or load-management pre-wiring."
      );
    }
  } else if (projectType === "heat_pump") {
    if (tags.has("title_24")) {
      traps.push(
        "2025 CA Title 24 Part 6 (eff. Jan 1, 2026) establishes heat-pump space/water heating as residential baseline."
      );
    }
    if (tags.has("emt_conduit")) {
      traps.push(
        "New 240V heat-pump circuits must use metal conduit (EMT/RMC) under Chicago Title 14E."
      );
    }
  }

  for (const note of city.key_local_amendments) {
    if (!traps.includes(note)) traps.push(note);
  }
  return { traps, disqualified };
}

function buildBcatAndStateTraps(
  bcat: FemaBcatRawAttributes | null,
  stateAbbr: string,
  stateRec: StateBaselineRecord | undefined,
  projectType: AddressProjectType | null,
  femaStatus: FemaBcatStatus
): { traps: string[]; disqualified: string[] } {
  const traps: string[] = [];
  const disqualified: string[] = [];

  if (bcat) {
    if (bcat.Local_Code_Weakening_Note) {
      traps.push(`FEMA BCAT local weakening note: ${bcat.Local_Code_Weakening_Note}`);
    }
    if (bcat.Flood_Hazard_Notes) {
      traps.push(`Flood hazard note (FEMA BCAT): ${bcat.Flood_Hazard_Notes}`);
    }
    if (bcat.Hurricane_Wind_Notes) {
      traps.push(`Hurricane/wind note (FEMA BCAT): ${bcat.Hurricane_Wind_Notes}`);
    }
    if (bcat.Seismic_Hazard_Notes) {
      traps.push(`Seismic note (FEMA BCAT): ${bcat.Seismic_Hazard_Notes}`);
    }
    if (bcat.Tornado_Hazard_Notes) {
      traps.push(`Tornado note (FEMA BCAT): ${bcat.Tornado_Hazard_Notes}`);
    }
    if (bcat.Damaging_Wind_Notes) {
      traps.push(`Damaging wind note (FEMA BCAT): ${bcat.Damaging_Wind_Notes}`);
    }
    if (bcat.Combined_Hazard_Code === "0") {
      disqualified.push(
        "FEMA BCAT flags Combined_Hazard_Code = 0 (no adopted hazard-resistant model code tracked); verify directly with local building official and insurer."
      );
    }
    if (bcat.WUI_Risk === "T" && bcat.WUI_Building_Code && bcat.WUI_Building_Code !== "No Data") {
      traps.push(`Wildland-Urban Interface (WUI): High risk (code: ${bcat.WUI_Building_Code}).`);
    }
  } else {
    traps.push(
      femaStatus === "timeout"
        ? "FEMA BCAT spatial lookup timed out (>3.5s); fell back cleanly to verified state baseline. Retry shortly for parcel-level hazard attributes."
        : femaStatus === "error"
          ? "FEMA BCAT spatial service returned an upstream error; fell back cleanly to verified state baseline."
          : "No FEMA BCAT municipal polygon intersected this coordinate; showing verified state baseline (common in unincorporated areas)."
    );
  }

  traps.push(
    "IECC energy code and NEC electrical edition reflect the verified state baseline — local municipal amendments may override statewide minimums."
  );

  if (stateAbbr === "FL") {
    traps.push("TRANSITION ALERT: 9th Edition Florida Building Code (2024 I-Codes + 2023 NEC) takes effect Dec 31, 2026.");
  } else if (stateAbbr === "DC") {
    traps.push("TRANSITION ALERT: DC all-electric mandate takes effect Jan 1, 2027.");
  } else if (stateAbbr === "TX") {
    traps.push("TX TDLR enforces 2026 NEC statewide (eff. Sep 1, 2026); verify whether local municipal ordinance lags on 2023 NEC.");
  } else if (stateAbbr === "CA") {
    traps.push("2025 CA Title 24 Part 6 (eff. Jan 1, 2026) sets heat-pump baseline; AB 130 freezes new local residential reach codes through Jun 2031.");
  }

  if (projectType === "residential_solar") {
    traps.push("SolarAPP+ adoption is determined at the local AHJ level; check gosolarapp.org for this municipality.");
  } else if (projectType === "commercial_ti" && stateAbbr === "TX") {
    traps.push("Commercial projects over $50,000 require Texas Accessibility Standards (TAS) review via TDLR.");
  }

  if (
    stateRec &&
    (stateRec.ibc.toLowerCase().includes("home rule") ||
      stateRec.irc.toLowerCase().includes("home rule")) &&
    !bcat?.Building_Code
  ) {
    disqualified.push(
      `${stateRec.name} is a Home Rule state without a single mandatory statewide code edition; confirm exact municipal AHJ.`
    );
  }

  return { traps, disqualified };
}

function stateUpcomingTransition(stateAbbr: string): string | null {
  if (stateAbbr === "FL") return "9th Ed. 2026 FBC takes effect Dec 31, 2026.";
  if (stateAbbr === "DC") return "All-electric mandate eff. Jan 1, 2027.";
  return null;
}

export async function resolveAddressBuildingCodes(
  address: string,
  projectType: string | null,
  origin: string = DEFAULT_ORIGIN
): Promise<AddressResolutionResult> {
  const safeOrigin = safeHttpUrl(origin)?.replace(/\/+$/, "") ?? DEFAULT_ORIGIN;
  const trimmed = (address ?? "").trim().replace(/\s+/g, " ");
  const resolvedAt = new Date().toISOString();

  if (!isSafeAddressInput(trimmed)) {
    return {
      ok: false,
      error_code: "invalid_address",
      error:
        "Provide a plain US street address between 5 and 200 characters (e.g., '111 NW 1st St, Miami, FL 33128').",
      input_address: trimmed.slice(0, 200),
      example_addresses: EXAMPLE_ADDRESSES,
      retry_url: `${safeOrigin}/api/v1/address?q=${encodeURIComponent(EXAMPLE_ADDRESSES[0]!)}`,
      verified_at: VERIFIED_AT,
      source_urls: [
        "https://geocoding.geo.census.gov/geocoder/",
        FEMA_BCAT_PORTAL_URL,
      ],
    };
  }

  const parsedProj = normalizeProjectType(projectType);
  if (!parsedProj.ok) {
    return {
      ok: false,
      error_code: "invalid_project_type",
      error: `Unknown project type "${parsedProj.raw}".`,
      input_address: trimmed,
      valid_project_types: PROJECT_TYPES,
      did_you_mean: suggestClosest(parsedProj.raw, PROJECT_TYPES, 3),
      example_addresses: EXAMPLE_ADDRESSES,
      retry_url: `${safeOrigin}/api/v1/address?q=${encodeURIComponent(
        trimmed
      )}&project=residential_solar`,
      verified_at: VERIFIED_AT,
      source_urls: [
        "https://geocoding.geo.census.gov/geocoder/",
        FEMA_BCAT_PORTAL_URL,
      ],
    };
  }
  const activeProject = parsedProj.value;

  const geoResult = await fetchCensusGeocode(trimmed);
  if (!geoResult.ok) {
    if (geoResult.reason === "no_match") {
      return {
        ok: false,
        error_code: "address_not_matched",
        error: `US Census Geocoder found no street-address match for "${trimmed}". Include street number, street name, city, state, and ZIP.`,
        input_address: trimmed,
        example_addresses: EXAMPLE_ADDRESSES,
        retry_url: `${safeOrigin}/api/v1/address?q=${encodeURIComponent(EXAMPLE_ADDRESSES[0]!)}`,
        verified_at: VERIFIED_AT,
        source_urls: [
          "https://geocoding.geo.census.gov/geocoder/",
          FEMA_BCAT_PORTAL_URL,
        ],
      };
    }
    return {
      ok: false,
      error_code: geoResult.reason === "timeout" ? "geocoder_timeout" : "geocoder_error",
      error:
        geoResult.reason === "timeout"
          ? "US Census Geocoder timed out (>5s). Please retry."
          : `US Census Geocoder error (${geoResult.detail ?? "upstream failure"}). Please retry.`,
      input_address: trimmed,
      example_addresses: EXAMPLE_ADDRESSES,
      retry_url: `${safeOrigin}/api/v1/address?q=${encodeURIComponent(trimmed)}${
        activeProject ? `&project=${activeProject}` : ""
      }`,
      verified_at: VERIFIED_AT,
      source_urls: ["https://geocoding.geo.census.gov/geocoder/"],
    };
  }

  const geo = geoResult.match;
  const bcatRes = await fetchFemaBcat(geo.lon, geo.lat);
  const bcat = bcatRes.raw;
  const stateRec = Object.hasOwn(STATE_BASELINES, geo.state_abbr)
    ? STATE_BASELINES[geo.state_abbr]
    : undefined;

  const curated = matchCuratedCity(geo, bcat?.Place ?? null);
  const canonicalUrl = `${safeOrigin}/api/v1/address?q=${encodeURIComponent(
    geo.matched_address
  )}${activeProject ? `&project=${activeProject}` : ""}`;
  const stateProfileUrl = `${safeOrigin}/state/${geo.state_abbr.toLowerCase()}`;

  const bcatUrls = [
    bcat?.State_Building_Code_Link_1,
    bcat?.State_Building_Code_Link_2,
    bcat?.State_Building_Code_Link_3,
    bcat?.NFIP_State_URL,
  ];

  // Tier 1: Curated 25-city AHJ overlay (enriched with live FEMA BCAT hazard data)
  if (curated) {
    const { traps, disqualified } = buildCuratedTraps(curated, activeProject);
    let bcatDivergence: string | null = null;
    if (bcat?.Building_Code) {
      const bcatYear = extractModelCodeYear(bcat.Building_Code);
      const curatedYear = extractModelCodeYear(curated.ibc_edition);
      if (bcatYear && curatedYear && bcatYear !== curatedYear) {
        bcatDivergence = `FEMA BCAT (${bcat.Data_Currency_ISO ?? "latest"}) lists "${bcat.Building_Code}" for ${
          bcat.Place ?? curated.city
        }, whereas SpecVerify's curated AHJ record (${curated.verified_at}) reflects "${curated.ibc_edition}". Curated municipal code takes precedence; verify active permit cutoffs at ${curated.ahj_url}.`;
      } else if (curated.upcoming_transition) {
        bcatDivergence = `FEMA BCAT currently shows "${bcat.Building_Code}" (matches current model-code basis); upcoming local change: ${curated.upcoming_transition}`;
      }
    }

    return {
      ok: true,
      resolution_tier: "curated_city",
      jurisdiction: `${curated.city}, ${curated.state}`,
      state: curated.state,
      county: geo.county_name ?? curated.county,
      city_slug: curated.slug,
      ahj_name: curated.ahj_name,
      ahj_url: curated.ahj_url,
      project_type: activeProject,
      project_label: activeProject ? PROJECT_TYPE_LABELS[activeProject] : null,
      codes: {
        ibc: curated.ibc_edition,
        irc: curated.irc_edition,
        iecc: curated.iecc_edition,
        ashrae_90_1: curated.ashrae_90_1_edition,
        nec: curated.nec_edition,
        iebc: bcat?.Existing_Building_Code ?? null,
        wui: bcat?.WUI_Building_Code ?? null,
      },
      solarapp_eligible: curated.solarapp_adopted,
      solar_portal_note: curated.solar_portal_note,
      upcoming_transition: curated.upcoming_transition,
      amendment_traps: traps,
      disqualified_with_reason: disqualified,
      hazard_profile: bcat ? buildHazardProfile(bcat) : null,
      fema_bcat_status: bcatRes.status,
      fema_bcat_raw: bcat,
      bcat_divergence_note: bcatDivergence,
      geocoder_match: geo,
      source_urls: dedupeSources([
        ...curated.source_urls,
        "https://geocoding.geo.census.gov/geocoder/",
        FEMA_BCAT_PORTAL_URL,
        ...bcatUrls,
      ]),
      verified_at: curated.verified_at,
      resolved_at: resolvedAt,
      canonical_url: canonicalUrl,
      city_profile_url: `${safeOrigin}/city/${curated.slug}`,
      state_profile_url: stateProfileUrl,
    };
  }

  // Tier 2: Live FEMA BCAT 30,467-jurisdiction spatial polygon match + verified lag overrides + state baseline IECC/NEC
  const lagOverride = matchFemaBcatLagOverride(geo);
  if (bcat || lagOverride) {
    const placeLabel =
      bcat?.Place ?? geo.place_basename ?? geo.county_name ?? geo.state_name;
    const { traps, disqualified } = buildBcatAndStateTraps(
      bcat,
      geo.state_abbr,
      stateRec,
      activeProject,
      bcatRes.status
    );
    const mergedTraps = lagOverride
      ? [
          ...lagOverride.extra_traps,
          ...traps.filter(
            (t) =>
              !t.startsWith(
                "IECC energy code and NEC electrical edition reflect the verified state baseline"
              )
          ),
        ]
      : traps;
    const stateIbc = stateRec?.ibc ?? "Verify local AHJ";
    const stateIrc = stateRec?.irc ?? "Verify local AHJ";
    const iecc = stateRec
      ? `${stateRec.iecc} (state baseline — verify local AHJ)`
      : "Verify state/local energy code";
    const nec = stateRec
      ? `${stateRec.nec} (state baseline — verify local AHJ)`
      : "Verify state/local NEC adoption";

    const divergenceNote = lagOverride
      ? bcat?.Building_Code
        ? `FEMA BCAT (${bcat.Data_Currency_ISO ?? "latest"}) still lists "${bcat.Building_Code}" / "${bcat.Res_Code ?? "N/A"}". ${lagOverride.divergence_summary}`
        : lagOverride.divergence_summary
      : (bcat?.Adoption_Notes ?? null);

    return {
      ok: true,
      resolution_tier: "fema_bcat_jurisdiction",
      jurisdiction: lagOverride
        ? lagOverride.jurisdiction
        : `${placeLabel}, ${geo.state_abbr}`,
      state: geo.state_abbr,
      county: bcat?.County ? `${bcat.County} County` : geo.county_name,
      city_slug: null,
      ahj_name: lagOverride
        ? lagOverride.ahj_name
        : `${placeLabel} (${bcat?.County ? `${bcat.County} County, ` : ""}${geo.state_abbr}) — FEMA BCAT Tracked AHJ`,
      ahj_url: lagOverride
        ? lagOverride.ahj_url
        : (bcat?.State_Building_Code_Link_1 ??
          stateRec?.source_url ??
          FEMA_BCAT_PORTAL_URL),
      project_type: activeProject,
      project_label: activeProject ? PROJECT_TYPE_LABELS[activeProject] : null,
      codes: lagOverride
        ? lagOverride.codes
        : {
            ibc: bcat?.Building_Code ?? `${stateIbc} (state baseline)`,
            irc: bcat?.Res_Code ?? `${stateIrc} (state baseline)`,
            iecc,
            ashrae_90_1: "See DOE BECP state portal (state baseline)",
            nec,
            iebc: bcat?.Existing_Building_Code ?? null,
            wui: bcat?.WUI_Building_Code ?? null,
          },
      solarapp_eligible: "verify_local_ahj",
      solar_portal_note:
        "SolarAPP+ adoption is tracked locally at gosolarapp.org and not published in FEMA BCAT.",
      upcoming_transition: stateUpcomingTransition(geo.state_abbr),
      amendment_traps: mergedTraps,
      disqualified_with_reason: disqualified,
      hazard_profile: bcat ? buildHazardProfile(bcat) : null,
      fema_bcat_status: bcatRes.status,
      fema_bcat_raw: bcat,
      bcat_divergence_note: divergenceNote,
      geocoder_match: geo,
      source_urls: dedupeSources([
        ...(lagOverride ? lagOverride.source_urls : []),
        FEMA_BCAT_PORTAL_URL,
        "https://geocoding.geo.census.gov/geocoder/",
        ...bcatUrls,
        stateRec?.source_url,
        ...DATA.metadata.primary_sources.slice(0, 3),
      ]),
      verified_at: lagOverride
        ? lagOverride.verified_at
        : (bcat?.Data_Currency_ISO ?? VERIFIED_AT),
      resolved_at: resolvedAt,
      canonical_url: canonicalUrl,
      city_profile_url: null,
      state_profile_url: stateProfileUrl,
    };
  }

  // Tier 3: Clean state baseline fallback (never fails or fabricates!)
  const { traps, disqualified } = buildBcatAndStateTraps(
    null,
    geo.state_abbr,
    stateRec,
    activeProject,
    bcatRes.status
  );
  const placeFallback = geo.place_basename ?? geo.county_name ?? geo.state_name;

  return {
    ok: true,
    resolution_tier: "state_baseline",
    jurisdiction: `${placeFallback}, ${geo.state_abbr} (State Baseline)`,
    state: geo.state_abbr,
    county: geo.county_name,
    city_slug: null,
    ahj_name: `${geo.state_name} State Baseline (verify local AHJ)`,
    ahj_url: stateRec?.source_url ?? FEMA_BCAT_PORTAL_URL,
    project_type: activeProject,
    project_label: activeProject ? PROJECT_TYPE_LABELS[activeProject] : null,
    codes: {
      ibc: stateRec?.ibc ?? "Verify local AHJ",
      irc: stateRec?.irc ?? "Verify local AHJ",
      iecc: stateRec?.iecc ?? "Verify local AHJ",
      ashrae_90_1: "See DOE BECP state portal",
      nec: stateRec?.nec ?? "Verify local AHJ",
      iebc: null,
      wui: null,
    },
    solarapp_eligible: "verify_local_ahj",
    solar_portal_note:
      "SolarAPP+ adoption is determined locally by the municipality or county.",
    upcoming_transition: stateUpcomingTransition(geo.state_abbr),
    amendment_traps: traps,
    disqualified_with_reason: disqualified,
    hazard_profile: null,
    fema_bcat_status: bcatRes.status,
    fema_bcat_raw: null,
    bcat_divergence_note: null,
    geocoder_match: geo,
    source_urls: dedupeSources([
      stateRec?.source_url,
      "https://geocoding.geo.census.gov/geocoder/",
      FEMA_BCAT_PORTAL_URL,
      ...DATA.metadata.primary_sources.slice(0, 3),
    ]),
    verified_at: VERIFIED_AT,
    resolved_at: resolvedAt,
    canonical_url: canonicalUrl,
    city_profile_url: null,
    state_profile_url: stateProfileUrl,
  };
}

function compactResult(res: AddressResolutionSuccess): Record<string, unknown> {
  return {
    ok: true,
    resolution_tier: res.resolution_tier,
    jurisdiction: res.jurisdiction,
    matched_address: res.geocoder_match.matched_address,
    ahj_name: res.ahj_name,
    project_type: res.project_type,
    codes: {
      ibc: res.codes.ibc,
      irc: res.codes.irc,
      iecc: res.codes.iecc,
      nec: res.codes.nec,
    },
    solarapp_eligible: res.solarapp_eligible,
    combined_hazard_code: res.hazard_profile?.combined_code ?? null,
    nfip_cid: res.hazard_profile?.nfip_cid ?? null,
    disqualified_with_reason: res.disqualified_with_reason,
    top_traps: res.amendment_traps.slice(0, 4),
    verified_at: res.verified_at,
    source_urls: res.source_urls.slice(0, 4),
  };
}

function getEdgeCache(): Cache | null {
  try {
    if (typeof caches !== "undefined" && caches && "default" in caches) {
      const def = (caches as unknown as { default?: Cache }).default;
      return def ?? null;
    }
  } catch {
    return null;
  }
  return null;
}

function makeCacheKey(
  origin: string,
  normalizedAddress: string,
  projectType: string | null
): Request {
  const keyUrl = new URL(`${origin}/__cache/address-v2`);
  keyUrl.searchParams.set("q", normalizedAddress.trim().toLowerCase().replace(/\s+/g, " "));
  if (projectType) keyUrl.searchParams.set("p", projectType);
  return new Request(keyUrl.toString(), { method: "GET" });
}

async function resolveWithEdgeCache(
  address: string,
  projectType: string | null,
  origin: string
): Promise<{ result: AddressResolutionResult; cacheStatus: "HIT" | "MISS" | "BYPASS" }> {
  const trimmed = address.trim().replace(/\s+/g, " ");
  const projNorm = normalizeProjectType(projectType);
  const canUseCache = isSafeAddressInput(trimmed) && projNorm.ok;
  const cache = canUseCache ? getEdgeCache() : null;
  const cacheKey = cache ? makeCacheKey(origin, trimmed, projNorm.ok ? projNorm.value : null) : null;

  if (cache && cacheKey) {
    try {
      const hit = await cache.match(cacheKey);
      if (hit) {
        const cached = (await hit.json()) as AddressResolutionResult;
        return { result: cached, cacheStatus: "HIT" };
      }
    } catch {
      // Ignore cache read failures and proceed live
    }
  }

  const result = await resolveAddressBuildingCodes(trimmed, projectType, origin);

  // Cache only full successes (curated_city or fema_bcat_jurisdiction) for 7 days.
  // Never poison the 7-day edge cache with errors, unmatched addresses, or transient timeout fallbacks.
  if (
    cache &&
    cacheKey &&
    result.ok &&
    (result.resolution_tier === "curated_city" ||
      result.resolution_tier === "fema_bcat_jurisdiction")
  ) {
    try {
      const entry = new Response(JSON.stringify(result), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": `public, max-age=3600, s-maxage=${EDGE_CACHE_TTL_SECONDS}`,
        },
      });
      await cache.put(cacheKey, entry);
    } catch {
      // Ignore cache write errors in non-Workers environments
    }
    return { result, cacheStatus: "MISS" };
  }

  return { result, cacheStatus: canUseCache ? "MISS" : "BYPASS" };
}

function wantsMarkdown(request: Request): boolean {
  const accept = (request.headers.get("Accept") || "").toLowerCase();
  return accept.includes("text/markdown") && !accept.includes("text/html");
}

function wantsJson(request: Request): boolean {
  const accept = (request.headers.get("Accept") || "").toLowerCase();
  return accept.includes("application/json") && !accept.includes("text/html");
}

function cacheHeaderForResult(result: AddressResolutionResult): string {
  if (!result.ok) return "no-store";
  if (
    result.resolution_tier === "state_baseline" &&
    (result.fema_bcat_status === "timeout" || result.fema_bcat_status === "error")
  ) {
    return `public, max-age=30, s-maxage=${FALLBACK_CACHE_TTL_SECONDS}`;
  }
  return `public, max-age=3600, s-maxage=${EDGE_CACHE_TTL_SECONDS}`;
}

function renderResultMarkdown(res: AddressResolutionResult, origin: string): string {
  if (!res.ok) {
    return [
      `# Address Lookup Error — ${res.error_code}`,
      ``,
      `${res.error}`,
      ``,
      `- Input: \`${res.input_address}\``,
      `- Example: \`${origin}/api/v1/address?q=${encodeURIComponent(EXAMPLE_ADDRESSES[0]!)}\``,
      `- Retry: ${res.retry_url}`,
      ``,
    ].join("\n");
  }

  const lines: string[] = [
    `# ${res.jurisdiction} — Address Building Code Lookup`,
    ``,
    `> **Resolution Tier:** \`${res.resolution_tier}\` · **Verified:** ${res.verified_at} · **FEMA BCAT:** \`${res.fema_bcat_status}\``,
    ``,
    `- **Matched Address:** ${res.geocoder_match.matched_address} (${res.geocoder_match.lat.toFixed(5)}, ${res.geocoder_match.lon.toFixed(5)})`,
    `- **Authority Having Jurisdiction (AHJ):** ${res.ahj_name} (${res.ahj_url})`,
    `- **Project Type:** ${res.project_label ?? "General (all project types)"}`,
    `- **IBC:** ${res.codes.ibc}`,
    `- **IRC:** ${res.codes.irc}`,
    `- **IECC:** ${res.codes.iecc}`,
    `- **NEC:** ${res.codes.nec}`,
  ];
  if (res.codes.iebc) lines.push(`- **IEBC:** ${res.codes.iebc}`);
  if (res.codes.wui) lines.push(`- **WUI:** ${res.codes.wui}`);
  lines.push(`- **SolarAPP+:** ${String(res.solarapp_eligible)} — ${res.solar_portal_note}`);

  if (res.hazard_profile) {
    lines.push(
      ``,
      `## FEMA BCAT Hazard Profile`,
      `- **Combined Hazard Code:** ${res.hazard_profile.combined_label}`,
      `- **NFIP Community ID:** ${res.hazard_profile.nfip_cid ?? "N/A"}`,
      `- **Flood Risk:** ${res.hazard_profile.flood.high_risk ? "High" : "Standard"} (code ${res.hazard_profile.flood.code ?? "NA"}) | **Seismic:** ${res.hazard_profile.seismic.high_risk ? "High" : "Standard"} (code ${res.hazard_profile.seismic.code ?? "NA"}) | **Hurricane:** ${res.hazard_profile.hurricane.high_risk ? "High" : "Standard"} (code ${res.hazard_profile.hurricane.code ?? "NA"}) | **WUI:** ${res.hazard_profile.wui.high_risk ? "High" : "Standard"} (code ${res.hazard_profile.wui.code ?? "NA"})`
    );
  }

  if (res.bcat_divergence_note) {
    lines.push(``, `## Source Alignment Note`, res.bcat_divergence_note);
  }
  if (res.disqualified_with_reason.length > 0) {
    lines.push(``, `## Disqualifications / Hard Stops`, ...res.disqualified_with_reason.map((d) => `- ${d}`));
  }
  if (res.amendment_traps.length > 0) {
    lines.push(``, `## Key Amendments & Traps`, ...res.amendment_traps.map((t) => `- ${t}`));
  }
  lines.push(``, `## Primary Sources`, ...res.source_urls.map((u) => `- ${u}`), ``);
  return lines.join("\n");
}

function renderAddressStyles(): string {
  return `
    :root {
      --bg: #f8fafc; --surface: #ffffff; --ink: #0f172a; --muted: #475569;
      --border: #e2e8f0; --accent: #0369a1; --accent-soft: #e0f2fe;
      --warn-bg: #fffbeb; --warn-border: #fcd34d; --warn-ink: #92400e;
      --ok-bg: #ecfdf5; --ok-ink: #065f46; --bad-bg: #fef2f2; --bad-ink: #991b1b;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
      background: var(--bg); color: var(--ink); line-height: 1.55; font-size: 15px;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .site-header { background: #0f172a; color: #f8fafc; border-bottom: 1px solid #1e293b; }
    .header-inner {
      max-width: 1140px; margin: 0 auto; padding: 14px 20px;
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
    }
    .brand { color: #f8fafc; font-weight: 700; font-size: 17px; letter-spacing: -0.02em; }
    .brand span { color: #38bdf8; }
    .main-nav { display: flex; flex-wrap: wrap; gap: 16px; font-size: 14px; }
    .main-nav a { color: #cbd5e1; font-weight: 500; }
    .main-nav a:hover { color: #ffffff; text-decoration: none; }
    main { max-width: 1140px; margin: 0 auto; padding: 28px 20px 64px; }
    .card {
      background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
      padding: 20px 22px; margin-bottom: 20px;
    }
    .atomic-block {
      background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--accent);
      border-radius: 8px; padding: 18px 22px; margin-bottom: 20px;
    }
    .alert-box {
      background: var(--warn-bg); border: 1px solid var(--warn-border); color: var(--warn-ink);
      border-radius: 8px; padding: 14px 18px; margin-bottom: 18px; font-size: 14px;
    }
    .err-box {
      background: var(--bad-bg); border: 1px solid #fecaca; color: var(--bad-ink);
      border-radius: 8px; padding: 14px 18px; margin-bottom: 18px; font-size: 14px;
    }
    .form-grid {
      display: grid; grid-template-columns: 2fr 1fr auto; gap: 12px; align-items: end;
    }
    @media (max-width: 720px) { .form-grid { grid-template-columns: 1fr; } }
    label { display: block; font-size: 12px; font-weight: 600; color: var(--muted); margin-bottom: 4px; text-transform: uppercase; letter-spacing: 0.04em; }
    input[type="text"], select {
      width: 100%; padding: 10px 12px; border: 1px solid var(--border); border-radius: 6px;
      font-size: 14px; background: #fff; color: var(--ink);
    }
    .btn {
      display: inline-block; background: var(--accent); color: #fff; border: none;
      border-radius: 6px; padding: 10px 18px; font-size: 14px; font-weight: 600; cursor: pointer;
    }
    .btn:hover { background: #075985; text-decoration: none; }
    .badge {
      display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600;
    }
    .badge-ok { background: var(--ok-bg); color: var(--ok-ink); }
    .badge-warn { background: var(--warn-bg); color: var(--warn-ink); }
    .badge-info { background: var(--accent-soft); color: var(--accent); }
    .badge-bad { background: var(--bad-bg); color: var(--bad-ink); }
    table { width: 100%; border-collapse: collapse; font-size: 14px; }
    th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); background: #f8fafc; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
    .cta-banner {
      background: #0f172a; color: #f8fafc; border-radius: 10px; padding: 18px 20px;
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 14px; margin: 22px 0;
    }
    .cta-banner p { margin: 4px 0 0; color: #cbd5e1; font-size: 13.5px; }
    .cta-banner .btn { background: #38bdf8; color: #0f172a; }
    .source-list { padding-left: 18px; font-size: 13px; color: var(--muted); word-break: break-all; }
    .site-footer { border-top: 1px solid var(--border); background: var(--surface); padding: 20px; font-size: 13px; color: var(--muted); }
    .footer-inner { max-width: 1140px; margin: 0 auto; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; }
    code { background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-size: 13px; }
  `;
}

function tierBadge(tier: ResolutionTier): string {
  if (tier === "curated_city") {
    return `<span class="badge badge-ok">Curated AHJ + FEMA BCAT</span>`;
  }
  if (tier === "fema_bcat_jurisdiction") {
    return `<span class="badge badge-info">Live FEMA BCAT Jurisdiction</span>`;
  }
  return `<span class="badge badge-warn">State Baseline Fallback</span>`;
}

function renderAddressHtmlPage(
  origin: string,
  inputAddress: string,
  selectedProject: string,
  result: AddressResolutionResult | null,
  cacheStatus: string
): string {
  const canonicalPath = inputAddress
    ? `/address?q=${encodeURIComponent(inputAddress)}${
        selectedProject ? `&project=${encodeURIComponent(selectedProject)}` : ""
      }`
    : "/address";

  const projectOptions = [
    `<option value="">All / general</option>`,
    ...PROJECT_TYPES.map(
      (pt) =>
        `<option value="${escapeHtml(pt)}"${
          selectedProject === pt ? " selected" : ""
        }>${escapeHtml(PROJECT_TYPE_LABELS[pt])}</option>`
    ),
  ].join("");

  const examplesHtml = EXAMPLE_ADDRESSES.map(
    (ex) =>
      `<li><a href="/address?q=${encodeURIComponent(ex)}${
        selectedProject ? `&project=${encodeURIComponent(selectedProject)}` : ""
      }">${escapeHtml(ex)}</a></li>`
  ).join("");

  let resultHtml = "";
  if (result && !result.ok) {
    resultHtml = `
      <div class="err-box">
        <strong>Lookup error (${escapeHtml(result.error_code)}):</strong> ${escapeHtml(result.error)}
      </div>
    `;
  } else if (result && result.ok) {
    const hz = result.hazard_profile;
    const hazardRows = hz
      ? `
        <div class="card">
          <h2 style="margin-top:0">FEMA BCAT Natural-Hazard Profile</h2>
          <p style="margin-top:0;font-size:13.5px;color:var(--muted)">
            Combined Hazard Code: <strong>${escapeHtml(hz.combined_label)}</strong>
            ${hz.nfip_cid ? ` · NFIP CID: <code>${escapeHtml(hz.nfip_cid)}</code>` : ""}
            ${result.fema_bcat_raw?.FEMA_Region ? ` · FEMA Region ${escapeHtml(result.fema_bcat_raw.FEMA_Region)}` : ""}
          </p>
          <table>
            <thead><tr><th>Hazard</th><th>High Risk</th><th>FEMA Code</th></tr></thead>
            <tbody>
              <tr><td>Flood</td><td>${hz.flood.high_risk ? "Yes" : hz.flood.high_risk === false ? "No" : "—"}</td><td>${escapeHtml(hz.flood.code ?? "NA")}</td></tr>
              <tr><td>Hurricane Wind</td><td>${hz.hurricane.high_risk ? "Yes" : hz.hurricane.high_risk === false ? "No" : "—"}</td><td>${escapeHtml(hz.hurricane.code ?? "NA")}</td></tr>
              <tr><td>Damaging Wind</td><td>${hz.damaging_wind.high_risk ? "Yes" : hz.damaging_wind.high_risk === false ? "No" : "—"}</td><td>${escapeHtml(hz.damaging_wind.code ?? "NA")}</td></tr>
              <tr><td>Seismic</td><td>${hz.seismic.high_risk ? "Yes" : hz.seismic.high_risk === false ? "No" : "—"}</td><td>${escapeHtml(hz.seismic.code ?? "NA")}</td></tr>
              <tr><td>Tornado</td><td>${hz.tornado.high_risk ? "Yes" : hz.tornado.high_risk === false ? "No" : "—"}</td><td>${escapeHtml(hz.tornado.code ?? "NA")}</td></tr>
              <tr><td>Wildland-Urban Interface (WUI)</td><td>${hz.wui.high_risk ? "Yes" : hz.wui.high_risk === false ? "No" : "—"}</td><td>${escapeHtml(hz.wui.code ?? "NA")}</td></tr>
            </tbody>
          </table>
        </div>
      `
      : "";

    const disqHtml =
      result.disqualified_with_reason.length > 0
        ? `<div class="card"><h2 style="margin-top:0;color:var(--bad-ink)">Disqualifications &amp; Hard Stops</h2><ul>${result.disqualified_with_reason
            .map((d) => `<li>${escapeHtml(d)}</li>`)
            .join("")}</ul></div>`
        : "";

    const trapsHtml =
      result.amendment_traps.length > 0
        ? `<div class="card"><h2 style="margin-top:0">Local Amendments, Notes &amp; Traps</h2><ul>${result.amendment_traps
            .map((t) => `<li>${escapeHtml(t)}</li>`)
            .join("")}</ul></div>`
        : "";

    const divergenceHtml = result.bcat_divergence_note
      ? `<div class="alert-box"><strong>Source Alignment Note:</strong> ${escapeHtml(
          result.bcat_divergence_note
        )}</div>`
      : "";

    const cityLink = result.city_profile_url
      ? ` · <a href="${escapeHtml(result.city_profile_url)}">Full City Profile</a>`
      : "";

    const sourcesHtml = result.source_urls
      .map((u) => `<li><a href="${escapeHtml(u)}" rel="noopener noreferrer">${escapeHtml(u)}</a></li>`)
      .join("");

    resultHtml = `
      <div class="card">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px">
          <h2 style="margin:0">${escapeHtml(result.jurisdiction)}</h2>
          <div>${tierBadge(result.resolution_tier)}</div>
        </div>
        <p style="margin:0 0 12px;font-size:13.5px;color:var(--muted)">
          Matched: <strong>${escapeHtml(result.geocoder_match.matched_address)}</strong>
          (${result.geocoder_match.lat.toFixed(5)}, ${result.geocoder_match.lon.toFixed(5)})
          · Verified: ${escapeHtml(result.verified_at)}
          · Cache: <code>${escapeHtml(cacheStatus)}</code>
          ${cityLink} · <a href="${escapeHtml(result.state_profile_url)}">${escapeHtml(result.state)} State Baseline</a>
        </p>
        <table>
          <thead><tr><th>Code</th><th>Adopted Edition / Status</th></tr></thead>
          <tbody>
            <tr><td><strong>AHJ</strong></td><td><a href="${escapeHtml(result.ahj_url)}" rel="noopener noreferrer">${escapeHtml(result.ahj_name)}</a></td></tr>
            <tr><td><strong>IBC</strong></td><td>${escapeHtml(result.codes.ibc)}</td></tr>
            <tr><td><strong>IRC</strong></td><td>${escapeHtml(result.codes.irc)}</td></tr>
            <tr><td><strong>IECC</strong></td><td>${escapeHtml(result.codes.iecc)}</td></tr>
            <tr><td><strong>NEC</strong></td><td>${escapeHtml(result.codes.nec)}</td></tr>
            ${result.codes.iebc ? `<tr><td><strong>IEBC</strong></td><td>${escapeHtml(result.codes.iebc)}</td></tr>` : ""}
            ${result.codes.wui ? `<tr><td><strong>WUI</strong></td><td>${escapeHtml(result.codes.wui)}</td></tr>` : ""}
            <tr><td><strong>SolarAPP+</strong></td><td>${escapeHtml(String(result.solarapp_eligible))} — ${escapeHtml(result.solar_portal_note)}</td></tr>
          </tbody>
        </table>
      </div>
      ${divergenceHtml}
      ${disqHtml}
      ${trapsHtml}
      ${hazardRows}
      <div class="card">
        <h2 style="margin-top:0">Primary Sources &amp; API</h2>
        <p style="font-size:13px;color:var(--muted);margin-top:0">
          JSON API: <a href="${escapeHtml(result.canonical_url)}">${escapeHtml(result.canonical_url)}</a>
        </p>
        <ul class="source-list">${sourcesHtml}</ul>
      </div>
    `;
  }

  const ctaUrl = `/dossier-request?src=address${
    result && result.ok && result.city_slug ? `&city=${encodeURIComponent(result.city_slug)}` : ""
  }`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>US Address Building Code Lookup | SpecVerify Building Codes</title>
  <meta name="description" content="Resolve any US street address to adopted IBC, IRC, IECC, NEC building codes, FEMA BCAT hazard ratings, and curated AHJ amendments using free federal APIs." />
  <link rel="canonical" href="${escapeHtml(origin + canonicalPath)}" />
  <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
  <link rel="llms-txt" href="${escapeHtml(origin)}/llms.txt" />
  <style>${renderAddressStyles()}</style>
</head>
<body>
  <header class="site-header">
    <div class="header-inner">
      <a class="brand" href="/">SpecVerify <span>Codes</span></a>
      <nav class="main-nav" aria-label="Primary">
        <a href="/#cities">Cities</a>
        <a href="/#states">States</a>
        <a href="/address">Address</a>
        <a href="/solver">Solver</a>
        <a href="/compare">Compare</a>
        <a href="/about">About</a>
        <a href="/contact">Contact</a>
      </nav>
    </div>
  </header>
  <main>
    <div class="atomic-block">
      <h1 style="margin:0 0 8px;font-size:24px">Nationwide US Address Building Code Lookup</h1>
      <p style="margin:0;color:var(--muted);font-size:14.5px">
        Enter any US street address to resolve its live municipal Authority Having Jurisdiction (AHJ) across <strong>30,467 FEMA BCAT polygons</strong>, overlaid with SpecVerify's 25 curated high-density city amendments and 51 state baselines. Powered by keyless US Census Geocoder + FEMA BCAT ArcGIS FeatureServer — zero client JS.
      </p>
    </div>

    <div class="card">
      <form method="GET" action="/address" class="form-grid">
        <div>
          <label for="addr-q">US Street Address</label>
          <input id="addr-q" type="text" name="q" value="${escapeHtml(inputAddress)}" placeholder="e.g., 150 N Capitol Blvd, Boise, ID 83702" required />
        </div>
        <div>
          <label for="addr-project">Project Type (optional)</label>
          <select id="addr-project" name="project">${projectOptions}</select>
        </div>
        <div>
          <button type="submit" class="btn">Lookup Codes</button>
        </div>
      </form>
      <div style="margin-top:12px;font-size:13px;color:var(--muted)">
        Try: <ul style="display:inline;list-style:none;padding:0;margin:0">${examplesHtml
          .replace(/<li>/g, '<li style="display:inline;margin-right:12px">')}</ul>
      </div>
    </div>

    ${resultHtml}

    <div class="cta-banner">
      <div>
        <strong>$29 Timestamped Primary-Source Address Building-Code &amp; AHJ Brief (Early Access)</strong>
        <p>Need a signed, permit-ready PDF brief citing the exact AHJ ordinance, FEMA hazard code, and active cutoffs for this street address?</p>
      </div>
      <a class="btn" href="${escapeHtml(ctaUrl)}">Request Early Access ($0)</a>
    </div>
  </main>
  <footer class="site-footer">
    <div class="footer-inner">
      <div>
        <strong>SpecVerify Building Codes &amp; AHJ Index</strong> · Verified ${escapeHtml(VERIFIED_AT)} · Published by <a href="https://specverify.dev">SpecVerify Media</a>
      </div>
      <div>
        <a href="/about">Methodology</a> · <a href="/privacy">Privacy</a> · <a href="/terms">Terms</a> · <a href="/contact">Contact</a>
      </div>
    </div>
  </footer>
</body>
</html>`;
}

function buildJsonResponse(
  body: unknown,
  status: number,
  cacheControl: string,
  cacheStatus?: string
): Response {
  const h = securityHeaders("application/json; charset=utf-8", cacheControl);
  h.set("Vary", "Accept");
  if (cacheStatus) h.set("X-SpecVerify-Cache", cacheStatus);
  return new Response(JSON.stringify(body, null, 2), { status, headers: h });
}

function buildMdResponse(
  markdown: string,
  status: number,
  cacheControl: string,
  cacheStatus?: string
): Response {
  const h = securityHeaders("text/markdown; charset=utf-8", cacheControl);
  h.set("Vary", "Accept");
  if (cacheStatus) h.set("X-SpecVerify-Cache", cacheStatus);
  return new Response(markdown, { status, headers: h });
}

function buildHtmlResponse(
  html: string,
  status: number,
  cacheControl: string,
  cacheStatus?: string
): Response {
  const h = securityHeaders("text/html; charset=utf-8", cacheControl);
  h.set("Vary", "Accept");
  if (cacheStatus) h.set("X-SpecVerify-Cache", cacheStatus);
  return new Response(html, { status, headers: h });
}

function validateAndNormalizeQuery(
  url: URL,
  origin: string
):
  | {
      ok: true;
      q: string | null;
      project: string | null;
      format: string | null;
      fields: string[] | null;
    }
  | { ok: false; response: Response } {
  const unknown: string[] = [];
  let q: string | null = null;
  let project: string | null = null;
  let format: string | null = null;
  let fieldsRaw: string | null = null;

  for (const [rawKey, val] of url.searchParams.entries()) {
    const key = rawKey.toLowerCase();
    if (!Object.hasOwn(ADDRESS_PARAM_ALIASES, key)) {
      unknown.push(rawKey);
      continue;
    }
    const canonical = ADDRESS_PARAM_ALIASES[key];
    if (canonical === "q") q = val;
    else if (canonical === "project") project = val;
    else if (canonical === "format") format = val.trim().toLowerCase();
    else if (canonical === "fields") fieldsRaw = val;
  }

  if (unknown.length > 0) {
    const first = unknown[0] ?? "";
    const suggestions = suggestClosest(first, VALID_ADDRESS_PARAMS, 3);
    const exampleUrl = `${origin}/api/v1/address?q=${encodeURIComponent(
      EXAMPLE_ADDRESSES[0]!
    )}&project=residential_solar`;
    return {
      ok: false,
      response: buildJsonResponse(
        {
          error: `Unrecognized query parameter(s): ${unknown.join(", ")}.`,
          code: "UNKNOWN_QUERY_PARAM",
          unknown_params: unknown,
          valid_params: VALID_ADDRESS_PARAMS,
          did_you_mean: suggestions,
          retry_url: `${origin}/api/v1/address?q=${encodeURIComponent(
            q ?? EXAMPLE_ADDRESSES[0]!
          )}&project=residential_solar`,
          example_url: exampleUrl,
          hint: `Use only supported keys from valid_params (${VALID_ADDRESS_PARAMS.join(", ")}).`,
        },
        400,
        "no-store"
      ),
    };
  }

  if (format && !["full", "compact", "json", "md", "markdown"].includes(format)) {
    const exampleUrl = `${origin}/api/v1/address?q=${encodeURIComponent(
      EXAMPLE_ADDRESSES[0]!
    )}&format=compact`;
    return {
      ok: false,
      response: buildJsonResponse(
        {
          error: `Invalid format "${format}". Allowed: full, compact, json, md.`,
          code: "INVALID_FORMAT",
          valid_params: VALID_ADDRESS_PARAMS,
          allowed_values: ["full", "compact", "json", "md"],
          did_you_mean: suggestClosest(format, ["full", "compact", "json", "md"], 2),
          retry_url: `${origin}/api/v1/address?q=${encodeURIComponent(
            q ?? EXAMPLE_ADDRESSES[0]!
          )}&format=compact`,
          example_url: exampleUrl,
          hint: "Pass ?format=full, ?format=compact, ?format=json, or ?format=md.",
        },
        400,
        "no-store"
      ),
    };
  }

  let fields: string[] | null = null;
  if (fieldsRaw !== null) {
    const requested = fieldsRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const bad = requested.filter((f) => !ADDRESS_RESPONSE_FIELDS.has(f));
    if (bad.length > 0) {
      const exampleUrl = `${origin}/api/v1/address?q=${encodeURIComponent(
        EXAMPLE_ADDRESSES[0]!
      )}&fields=jurisdiction,resolution_tier,codes,verified_at`;
      return {
        ok: false,
        response: buildJsonResponse(
          {
            error: `Invalid field(s) in "fields": ${bad.join(", ")}.`,
            code: "INVALID_FIELD_NAME",
            invalid_fields: bad,
            valid_params: VALID_ADDRESS_PARAMS,
            valid_fields: [...ADDRESS_RESPONSE_FIELDS],
            retry_url: `${origin}/api/v1/address?q=${encodeURIComponent(
              q ?? EXAMPLE_ADDRESSES[0]!
            )}&fields=jurisdiction,resolution_tier,codes,verified_at`,
            example_url: exampleUrl,
            hint: "Select only allowlisted field names from valid_fields.",
          },
          400,
          "no-store"
        ),
      };
    }
    fields = requested;
  }

  return { ok: true, q, project, format, fields };
}

function httpStatusForError(code: AddressResolutionFailure["error_code"]): number {
  switch (code) {
    case "invalid_address":
    case "invalid_project_type":
      return 400;
    case "address_not_matched":
      return 404;
    case "geocoder_timeout":
      return 504;
    case "geocoder_error":
      return 502;
  }
}

export async function handleCodesAddressRoute(
  request: Request,
  url: URL,
  env: Record<string, string | undefined>
): Promise<Response> {
  const origin = `${url.protocol}//${url.host}`;
  const isMdExt = url.pathname.endsWith(".md");
  const cleanPath = isMdExt ? url.pathname.slice(0, -3) : url.pathname;

  if (request.method !== "GET" && request.method !== "HEAD") {
    return buildJsonResponse(
      {
        error: `Method ${request.method} not allowed. Use GET or HEAD.`,
        code: "METHOD_NOT_ALLOWED",
        allowed_methods: ["GET", "HEAD"],
        valid_params: VALID_ADDRESS_PARAMS,
        example_url: `${origin}/api/v1/address?q=${encodeURIComponent(EXAMPLE_ADDRESSES[0]!)}&project=residential_solar`,
        hint: "Use HTTP GET or HEAD with ?q=<US street address>.",
      },
      405,
      "no-store"
    );
  }

  // --- API Route: GET /api/v1/address ---
  if (cleanPath === "/api/v1/address") {
    const validated = validateAndNormalizeQuery(url, origin);
    if (!validated.ok) {
      return request.method === "HEAD"
        ? new Response(null, { status: 400, headers: validated.response.headers })
        : validated.response;
    }

    if (!validated.q || validated.q.trim().length < 5) {
      const exampleUrl = `${origin}/api/v1/address?q=${encodeURIComponent(
        EXAMPLE_ADDRESSES[0]!
      )}&project=residential_solar`;
      const errResp = buildJsonResponse(
        {
          ok: false,
          code: "INVALID_ADDRESS",
          error_code: "invalid_address",
          error:
            "Query parameter 'q' is required and must be a US street address of at least 5 characters.",
          valid_params: VALID_ADDRESS_PARAMS,
          example_addresses: EXAMPLE_ADDRESSES,
          retry_url: exampleUrl,
          example_url: exampleUrl,
          hint: "Pass a full US street address including city and state, e.g. ?q=111+NW+1st+St,+Miami,+FL+33128.",
          verified_at: VERIFIED_AT,
        },
        400,
        "no-store"
      );
      return request.method === "HEAD"
        ? new Response(null, { status: 400, headers: errResp.headers })
        : errResp;
    }

    const { result, cacheStatus } = await resolveWithEdgeCache(
      validated.q,
      validated.project,
      origin
    );
    const status = result.ok ? 200 : httpStatusForError(result.error_code);
    const cacheControl = cacheHeaderForResult(result);

    if (isMdExt || validated.format === "md" || validated.format === "markdown" || wantsMarkdown(request)) {
      const md = renderResultMarkdown(result, origin);
      const r = buildMdResponse(md, status, cacheControl, cacheStatus);
      return request.method === "HEAD" ? new Response(null, { status, headers: r.headers }) : r;
    }

    let payload: unknown = result;
    if (result.ok) {
      const datasetSha256 = await getCachedDatasetSha256("codes-address-bundle", buildingCodesData);
      const att = await createAttestation({
        domain: "codes.specverify.dev",
        endpoint: "/api/v1/address",
        verifiedAt: result.verified_at,
        datasetSha256,
        queryInput: {
          q: validated.q,
          matched_address: result.geocoder_match.matched_address,
          project: result.project_type,
        },
        verdictData: {
          resolution_tier: result.resolution_tier,
          jurisdiction: result.jurisdiction,
          codes: result.codes,
          solarapp_eligible: result.solarapp_eligible,
          disqualified_with_reason: result.disqualified_with_reason,
          verified_at: result.verified_at,
        },
        querySummary: `${result.geocoder_match.matched_address}${result.project_type ? ` (${result.project_type})` : ""}`,
        verdictSummary: `[${result.resolution_tier}] ${result.jurisdiction} | IBC: ${result.codes.ibc} | NEC: ${result.codes.nec}`,
        primarySourceUrls: result.source_urls,
        env,
      });

      if (validated.format === "compact") {
        payload = {
          ...compactResult(result),
          attestation: att.compact,
        };
      } else {
        const enriched = {
          ...result,
          attestation: att.attestation,
        };
        if (validated.fields && validated.fields.length > 0) {
          payload = pickAllowedFields(enriched, validated.fields, ADDRESS_RESPONSE_FIELDS);
        } else {
          payload = enriched;
        }
      }
    }

    const r = buildJsonResponse(payload, status, cacheControl, cacheStatus);
    return request.method === "HEAD" ? new Response(null, { status, headers: r.headers }) : r;
  }

  // --- HTML Route: GET /address ---
  if (cleanPath === "/address") {
    const rawQ = url.searchParams.get("q") ?? url.searchParams.get("address") ?? "";
    const rawProject =
      url.searchParams.get("project") ?? url.searchParams.get("project_type") ?? "";

    if (!rawQ.trim()) {
      if (isMdExt || wantsMarkdown(request)) {
        const md = [
          `# SpecVerify US Address Building Code Lookup`,
          ``,
          `Query any US street address across 30,467 FEMA BCAT jurisdictions + 25 curated AHJs + 51 state baselines:`,
          ``,
          `- API: \`GET ${origin}/api/v1/address?q=<street_address>&project=<optional>\``,
          `- Example: \`${origin}/api/v1/address?q=${encodeURIComponent(EXAMPLE_ADDRESSES[0]!)}&project=residential_solar&format=compact\``,
          ``,
        ].join("\n");
        const r = buildMdResponse(md, 200, isMdExt ? CACHE_CONTROL_PUBLIC : CACHE_CONTROL_NEGOTIATED);
        return request.method === "HEAD" ? new Response(null, { status: 200, headers: r.headers }) : r;
      }
      const html = renderAddressHtmlPage(origin, "", rawProject, null, "BYPASS");
      const r = buildHtmlResponse(html, 200, CACHE_CONTROL_NEGOTIATED);
      return request.method === "HEAD" ? new Response(null, { status: 200, headers: r.headers }) : r;
    }

    const { result, cacheStatus } = await resolveWithEdgeCache(
      rawQ,
      rawProject || null,
      origin
    );
    const status = result.ok ? 200 : httpStatusForError(result.error_code);
    const cacheControl = cacheHeaderForResult(result);

    if (isMdExt || wantsMarkdown(request)) {
      const r = buildMdResponse(renderResultMarkdown(result, origin), status, cacheControl, cacheStatus);
      return request.method === "HEAD" ? new Response(null, { status, headers: r.headers }) : r;
    }
    if (wantsJson(request)) {
      const r = buildJsonResponse(result, status, cacheControl, cacheStatus);
      return request.method === "HEAD" ? new Response(null, { status, headers: r.headers }) : r;
    }

    const html = renderAddressHtmlPage(origin, rawQ, rawProject, result, cacheStatus);
    const r = buildHtmlResponse(html, status, cacheControl, cacheStatus);
    return request.method === "HEAD" ? new Response(null, { status, headers: r.headers }) : r;
  }

  return buildJsonResponse(
    { error: `Address route not found: ${url.pathname}` },
    404,
    "no-store"
  );
}

export const CODES_ADDRESS_MCP_TOOL = {
  name: "codes_lookup_address",
  description:
    "Resolve any US street address to adopted IBC, IRC, IECC, NEC building codes, FEMA BCAT natural-hazard codes (30,467 US jurisdictions), NFIP community ID, SolarAPP+ eligibility, and curated local AHJ amendments (Miami-Dade HVHZ, NYC LL47, Chicago EMT, CA Title 24 + AB 130, TX 2026 NEC).",
  inputSchema: {
    type: "object",
    properties: {
      address: {
        type: "string",
        description:
          "Full US street address including street, city, state, and ZIP (e.g. '150 N Capitol Blvd, Boise, ID 83702').",
      },
      project_type: {
        type: "string",
        enum: PROJECT_TYPES,
        description: "Optional project type for targeted disqualifications and amendment traps.",
      },
      compact: {
        type: "boolean",
        description: "If true, returns a compact token-efficient summary.",
      },
    },
    required: ["address"],
  },
} as const;

export async function callCodesAddressMcpTool(
  args: Record<string, unknown>,
  origin: string = DEFAULT_ORIGIN
): Promise<{ content: Array<{ type: "text"; text: string }>; isError?: boolean }> {
  const address = typeof args["address"] === "string" ? args["address"] : "";
  const projectType = typeof args["project_type"] === "string" ? args["project_type"] : null;
  const compact = Boolean(args["compact"]);

  const { result } = await resolveWithEdgeCache(address, projectType, origin);
  const payload = result.ok && compact ? compactResult(result) : result;

  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    isError: !result.ok,
  };
}
