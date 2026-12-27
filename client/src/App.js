import { useState, useEffect, useRef, useCallback, useMemo, lazy, Suspense } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import useTargetURLs, { targetURLsKey } from './hooks/useTargetURLs.js';
import { cancelAllScanPolls, leaveTarget, targetFetch } from './utils/scanPolling.js';
import { DEFAULT_NUCLEI_TEMPLATES, DEFAULT_NUCLEI_SEVERITIES } from './utils/nucleiDefaults';
import { countURLToolEndpoints, getHttpxResultsCount, calculateEstimatedScanTime } from './utils/scanMetrics.js';
import { confirmDialog, RunHistorySheet, StatusPill, showToast as pushGlobalToast } from './components/ui';
import { TOOL_NAMES } from './data/toolNames.js';
import { countLines, gauSubdomainCount } from './workspace/sections/metricHelpers.js';
import AppShell from './shell/AppShell.js';
import ActivityProvider from './shell/ActivityProvider.js';
import {
  useHashRoute,
  isValidSectionId,
  parseHashRoute,
  resolveRememberedSection,
  serializeHashRoute,
  writeLastSection,
} from './shell/useHashRoute.js';
import { WorkspaceContext } from './workspace/WorkspaceContext.js';
import { useAutoScanState } from './workspace/useAutoScanState.js';
import CompanyWorkflow from './workspace/CompanyWorkflow.js';
import WildcardWorkflow from './workspace/WildcardWorkflow.js';
import URLWorkflow from './workspace/URLWorkflow.js';
import { getSection, getWorkflow, sectionLabelFor } from './workspace/sections/index.js';
import { computeSectionLocks, useTargetDataLocks } from './workspace/sections/locks.js';
import { resolveEffectiveWorkflow } from './workspace/sections/customWorkflow.js';
import { createScanStore } from './scan/scanStore.js';
import ScanStateProvider from './scan/ScanStateProvider.js';
import { buildScanSources } from './scan/scanSources.js';
import { useScanBridge } from './scan/useScanBridge.js';
import { resultRun } from './scan/resultRun';
import { ToolPreferencesProvider, useToolPreferencesState } from './scan/useToolPreferences.js';
import { workflowForTargetType } from './data/targetTypes.js';
import { apiPost, notifyScanError } from './utils/apiClient.js';
import { formatCount, isLiveStatus } from './utils/formatters';
import ThreatFlowLinks, { linkWriteAction } from './components/ThreatFlowLinks.js';
import ThreatNotes from './components/ThreatNotes.js';
import fetchAmassScans from './utils/fetchAmassScans.js';
import {
  Card,
  Row,
  Col,
  Button,
  Spinner,
  ProgressBar,
  Alert,
  Badge,
  Accordion,
  Form,
  Dropdown,
} from 'react-bootstrap';
import initiateAmassScan from './utils/initiateAmassScan';
import monitorScanStatus from './utils/monitorScanStatus';
import validateInput from './utils/validateInput.js';
import {
  getTypeIcon,
  getLastScanDate,
  getLatestScanStatus,
  getLatestScanTime,
  getLatestScanId,
  getExecutionTime,
  getResultLength,
  copyToClipboard,
} from './utils/miscUtils.js';
import initiateHttpxScan from './utils/initiateHttpxScan';
import monitorHttpxScanStatus from './utils/monitorHttpxScanStatus';
import initiateGauScan from './utils/initiateGauScan.js';
import monitorGauScanStatus from './utils/monitorGauScanStatus';
import initiateSublist3rScan from './utils/initiateSublist3rScan';
import monitorSublist3rScanStatus from './utils/monitorSublist3rScanStatus';
import initiateAssetfinderScan from './utils/initiateAssetfinderScan';
import monitorAssetfinderScanStatus from './utils/monitorAssetfinderScanStatus';
import initiateCTLScan from './utils/initiateCTLScan';
import monitorCTLScanStatus from './utils/monitorCTLScanStatus';
import initiateSubfinderScan from './utils/initiateSubfinderScan';
import monitorSubfinderScanStatus from './utils/monitorSubfinderScanStatus';
import consolidateSubdomains from './utils/consolidateSubdomains.js';
import fetchConsolidatedSubdomains from './utils/fetchConsolidatedSubdomains.js';
import consolidateCompanyDomains from './utils/consolidateCompanyDomains.js';
import consolidateAttackSurface from './utils/consolidateAttackSurface.js';
import investigateFQDNs from './utils/investigateFQDNs.js';
import fetchConsolidatedCompanyDomains from './utils/fetchConsolidatedCompanyDomains.js';
import fetchAttackSurfaceAssetCounts from './utils/fetchAttackSurfaceAssetCounts.js';
import consolidateNetworkRanges from './utils/consolidateNetworkRanges.js';
import fetchConsolidatedNetworkRanges from './utils/fetchConsolidatedNetworkRanges.js';
import monitorShuffleDNSScanStatus from './utils/monitorShuffleDNSScanStatus';
import initiateShuffleDNSScan from './utils/initiateShuffleDNSScan';
import initiateCeWLScan from './utils/initiateCeWLScan';
import monitorCeWLScanStatus from './utils/monitorCeWLScanStatus';
import initiateGoSpiderScan from './utils/initiateGoSpiderScan';
import monitorGoSpiderScanStatus from './utils/monitorGoSpiderScanStatus';
import initiateSubdomainizerScan from './utils/initiateSubdomainizerScan';
import monitorSubdomainizerScanStatus from './utils/monitorSubdomainizerScanStatus';
import initiateNucleiScan from './utils/initiateNucleiScan';
import monitorNucleiScanStatus from './utils/monitorNucleiScanStatus';
import initiateNucleiScreenshotScan from './utils/initiateNucleiScreenshotScan';
import monitorNucleiScreenshotScanStatus from './utils/monitorNucleiScreenshotScanStatus';
import initiateMetaDataScan, { initiateCompanyMetaDataScan, cancelMetaDataScan } from './utils/initiateMetaDataScan';
import monitorMetaDataScanStatus, { monitorCompanyMetaDataScanStatus } from './utils/monitorMetaDataScanStatus';
import fetchHttpxScans from './utils/fetchHttpxScans';
import { AUTO_SCAN_STEPS } from './utils/autoScanConstants';
import fetchAmassIntelScans from './utils/fetchAmassIntelScans';
import monitorAmassIntelScanStatus from './utils/monitorAmassIntelScanStatus';
import initiateAmassIntelScan from './utils/initiateAmassIntelScan';
import initiateCTLCompanyScan from './utils/initiateCTLCompanyScan';
import monitorCTLCompanyScanStatus from './utils/monitorCTLCompanyScanStatus';
import monitorMetabigorCompanyScanStatus from './utils/monitorMetabigorCompanyScanStatus';
import initiateMetabigorCompanyScan from './utils/initiateMetabigorCompanyScan';
import initiateSecurityTrailsCompanyScan from './utils/initiateSecurityTrailsCompanyScan';
import monitorSecurityTrailsCompanyScanStatus from './utils/monitorSecurityTrailsCompanyScanStatus';
import initiateCensysCompanyScan from './utils/initiateCensysCompanyScan';
import monitorCensysCompanyScanStatus from './utils/monitorCensysCompanyScanStatus';
import initiateGitHubReconScan from './utils/initiateGitHubReconScan';
import monitorGitHubReconScanStatus from './utils/monitorGitHubReconScanStatus';
import monitorShodanCompanyScanStatus from './utils/monitorShodanCompanyScanStatus.js';
import initiateShodanCompanyScan from './utils/initiateShodanCompanyScan';
import initiateInvestigateScan from './utils/initiateInvestigateScan';
import monitorInvestigateScanStatus from './utils/monitorInvestigateScanStatus';
import fetchMetabigorCompanyScans from './utils/fetchMetabigorCompanyScans';

import monitorIPPortScanStatus from './utils/monitorIPPortScanStatus';
import initiateIPPortScan from './utils/initiateIPPortScan';
import fetchIPPortScans from './utils/fetchIPPortScans';

import { initiateAmassEnumCompanyScan } from './utils/initiateAmassEnumCompanyScan.js';
import monitorAmassEnumCompanyScanStatus from './utils/monitorAmassEnumCompanyScanStatus.js';

// Add DNSx imports
import { initiateDNSxCompanyScan } from './utils/initiateDNSxCompanyScan.js';
import monitorDNSxCompanyScanStatus from './utils/monitorDNSxCompanyScanStatus.js';

// Add Katana Company imports
import { initiateKatanaCompanyScan } from './utils/initiateKatanaCompanyScan.js';
import monitorKatanaCompanyScanStatus from './utils/monitorKatanaCompanyScanStatus.js';

// Add Cloud Enum imports
import initiateCloudEnumScan from './utils/initiateCloudEnumScan';
import monitorCloudEnumScanStatus from './utils/monitorCloudEnumScanStatus';

// Add Attack Surface Visualization import

// Add URL workflow imports
import initiateKatanaURLScan from './utils/initiateKatanaURLScan';
import monitorKatanaURLScanStatus from './utils/monitorKatanaURLScanStatus';
import initiateLinkFinderURLScan from './utils/initiateLinkFinderURLScan';
import monitorLinkFinderURLScanStatus from './utils/monitorLinkFinderURLScanStatus';
import initiateWaybackURLsScan from './utils/initiateWaybackURLsScan';
import monitorWaybackURLsScanStatus from './utils/monitorWaybackURLsScanStatus';
import initiateGAUURLScan from './utils/initiateGAUURLScan';
import monitorGAUURLScanStatus from './utils/monitorGAUURLScanStatus';
import initiateGoSpiderURLScan from './utils/initiateGoSpiderURLScan';
import monitorGoSpiderURLScanStatus from './utils/monitorGoSpiderURLScanStatus';
import initiateFFUFURLScan from './utils/initiateFFUFURLScan';
import monitorFFUFURLScanStatus from './utils/monitorFFUFURLScanStatus';
import initiateWAFProbeScan from './utils/initiateWAFProbeScan';
import monitorWAFProbeScanStatus from './utils/monitorWAFProbeScanStatus';
import initiateArjunScan from './utils/initiateArjunScan';
import monitorArjunScanStatus from './utils/monitorArjunScanStatus';
import initiateX8Scan from './utils/initiateX8Scan';
import monitorX8ScanStatus from './utils/monitorX8ScanStatus';
// Pointers shows what the triage pass FOUND. This one shows what it did not answer, which on the
// measured run is 676 of 800 verdict rows. normalizeTriageStatus and triageCardLine live in the
// modal because the card line and the modal must say the same thing about the same run, and two
// spellings of "not knowing is not clean" is two answers to the same question.
import { ATTACK_TOOL_SECTIONS } from './data/attackTools';
import { WIRED_CATEGORIES } from './data/wiredCategories';


import { normalizeTriageStatus, triageCardLine } from './utils/triageCardHelpers';
import { summariseSessionTtl } from './utils/sessionCardHelpers';
const lazyNamed = (loader, exportName) => lazy(() => loader().then((m) => ({ default: m[exportName] })));
const AddScopeTargetModal = lazy(() => import('./modals/addScopeTargetModal.js'));
const AmassHistoryModal = lazy(() => import('./modals/AmassHistoryModal.js'));
const AutoScanHistoryModal = lazy(() => import('./modals/AutoScanHistoryModal.js'));
const AmassResultsSheet = lazy(() => import('./modals/AmassResultsSheet.js'));
const InfrastructureMapModal = lazy(() => import('./modals/InfrastructureMapModal.js'));
const ManualDomainResultsModal = lazy(() => import('./modals/ManualDomainResultsModal.js'));
const AmassIntelResultsModal = lazyNamed(() => import('./modals/amassIntelModals.js'), 'AmassIntelResultsModal');
const AmassIntelHistoryModal = lazyNamed(() => import('./modals/amassIntelModals.js'), 'AmassIntelHistoryModal');
const HttpxResultsModal = lazyNamed(() => import('./modals/httpxModals.js'), 'HttpxResultsModal');
const GauResultsModal = lazyNamed(() => import('./modals/gauModals.js'), 'GauResultsModal');
const Sublist3rResultsModal = lazyNamed(() => import('./modals/sublist3rModals.js'), 'Sublist3rResultsModal');
const AssetfinderResultsModal = lazyNamed(() => import('./modals/assetfinderModals.js'), 'AssetfinderResultsModal');
const SubfinderResultsModal = lazyNamed(() => import('./modals/subfinderModals.js'), 'SubfinderResultsModal');
const ShuffleDNSResultsModal = lazyNamed(() => import('./modals/shuffleDNSModals.js'), 'ShuffleDNSResultsModal');
const SettingsModal = lazy(() => import('./modals/SettingsModal.js'));
const NotesModal = lazy(() => import('./modals/NotesModal.js'));
const AccountSecurityModal = lazy(() => import('./modals/AccountSecurityModal.js'));
const TeamAdminModal = lazy(() => import('./modals/TeamAdminModal.js'));
const TargetAccessModal = lazy(() => import('./modals/TargetAccessModal.js'));
const CTLResultsModal = lazyNamed(() => import('./modals/CTLResultsModal'), 'CTLResultsModal');
const ReconResultsModal = lazyNamed(() => import('./modals/ReconResultsModal'), 'ReconResultsModal');
const UniqueSubdomainsModal = lazyNamed(() => import('./modals/UniqueSubdomainsModal'), 'UniqueSubdomainsModal');
const CeWLResultsModal = lazyNamed(() => import('./modals/cewlModals'), 'CeWLResultsModal');
const GoSpiderResultsModal = lazyNamed(() => import('./modals/gospiderModals'), 'GoSpiderResultsModal');
const SubdomainizerResultsModal = lazyNamed(() => import('./modals/subdomainizerModals'), 'SubdomainizerResultsModal');
const CTLCompanyResultsModal = lazyNamed(() => import('./modals/CTLCompanyResultsModal'), 'CTLCompanyResultsModal');
const CTLCompanyHistoryModal = lazyNamed(() => import('./modals/CTLCompanyResultsModal'), 'CTLCompanyHistoryModal');
const CloudEnumResultsModal = lazyNamed(() => import('./modals/CloudEnumResultsModal'), 'CloudEnumResultsModal');
const CloudEnumHistoryModal = lazyNamed(() => import('./modals/CloudEnumResultsModal'), 'CloudEnumHistoryModal');
const CloudEnumConfigModal = lazy(() => import('./modals/CloudEnumConfigModal'));
const NucleiConfigModal = lazy(() => import('./modals/NucleiConfigModal'));
const NucleiResultsModal = lazyNamed(() => import('./modals/NucleiResultsModal'), 'NucleiResultsModal');
const NucleiHistoryModal = lazyNamed(() => import('./modals/NucleiResultsModal'), 'NucleiHistoryModal');
const MetabigorCompanyResultsModal = lazyNamed(() => import('./modals/MetabigorCompanyResultsModal'), 'MetabigorCompanyResultsModal');
const MetabigorCompanyHistoryModal = lazyNamed(() => import('./modals/MetabigorCompanyResultsModal'), 'MetabigorCompanyHistoryModal');
const ReverseWhoisModal = lazy(() => import('./modals/ReverseWhoisModal.js'));
const SecurityTrailsCompanyResultsModal = lazyNamed(() => import('./modals/SecurityTrailsCompanyResultsModal'), 'SecurityTrailsCompanyResultsModal');
const SecurityTrailsCompanyHistoryModal = lazyNamed(() => import('./modals/SecurityTrailsCompanyResultsModal'), 'SecurityTrailsCompanyHistoryModal');
const CensysCompanyResultsModal = lazyNamed(() => import('./modals/CensysCompanyResultsModal'), 'CensysCompanyResultsModal');
const CensysCompanyHistoryModal = lazyNamed(() => import('./modals/CensysCompanyResultsModal'), 'CensysCompanyHistoryModal');
const GitHubReconResultsModal = lazyNamed(() => import('./modals/GitHubReconResultsModal'), 'GitHubReconResultsModal');
const GitHubReconHistoryModal = lazyNamed(() => import('./modals/GitHubReconResultsModal'), 'GitHubReconHistoryModal');
const ShodanCompanyResultsModal = lazyNamed(() => import('./modals/ShodanCompanyResultsModal'), 'ShodanCompanyResultsModal');
const ShodanCompanyHistoryModal = lazyNamed(() => import('./modals/ShodanCompanyResultsModal'), 'ShodanCompanyHistoryModal');
const AddWildcardTargetsModal = lazy(() => import('./modals/AddWildcardTargetsModal.js'));
const ExploreAttackSurfaceModal = lazy(() => import('./modals/ExploreAttackSurfaceModal.js'));
const TrimRecordsModal = lazy(() => import('./modals/TrimRecordsModal.js'));
const LiveWebServersResultsModal = lazy(() => import('./modals/LiveWebServersResultsModal.js'));
const AmassEnumConfigModal = lazy(() => import('./modals/AmassEnumConfigModal.js'));
const ConfigureHttpxModal = lazy(() => import('./modals/ConfigureHttpxModal.js'));
const DNSxConfigModal = lazy(() => import('./modals/DNSxConfigModal.js'));
const AmassEnumCompanyResultsModal = lazyNamed(() => import('./modals/AmassEnumCompanyResultsModal.js'), 'AmassEnumCompanyResultsModal');
const AmassEnumCompanyHistoryModal = lazyNamed(() => import('./modals/AmassEnumCompanyHistoryModal.js'), 'AmassEnumCompanyHistoryModal');
const DNSxCompanyResultsModal = lazyNamed(() => import('./modals/DNSxCompanyResultsModal.js'), 'DNSxCompanyResultsModal');
const DNSxCompanyHistoryModal = lazyNamed(() => import('./modals/DNSxCompanyHistoryModal.js'), 'DNSxCompanyHistoryModal');
const KatanaCompanyConfigModal = lazy(() => import('./modals/KatanaCompanyConfigModal.js'));
const KatanaCompanyResultsModal = lazy(() => import('./modals/KatanaCompanyResultsModal.js'));
const KatanaCompanyHistoryModal = lazyNamed(() => import('./modals/KatanaCompanyHistoryModal.js'), 'KatanaCompanyHistoryModal');
const AttackSurfaceVisualizationModal = lazy(() => import('./modals/AttackSurfaceVisualizationModal.js'));
const ManageAttackSurfaceModal = lazy(() => import('./modals/ManageAttackSurfaceModal.js'));
const CrawlerResultsSheet = lazy(() => import('./modals/CrawlerResultsSheet.js'));
const LinkFinderURLResultsModal = lazyNamed(() => import('./modals/LinkFinderURLResultsModal'), 'LinkFinderURLResultsModal');
const FFUFURLResultsModal = lazyNamed(() => import('./modals/FFUFURLResultsModal'), 'FFUFURLResultsModal');
const WAFProbeResultsModal = lazyNamed(() => import('./modals/WAFProbeResultsModal'), 'WAFProbeResultsModal');
const WAFProbeConfigModal = lazyNamed(() => import('./modals/WAFProbeConfigModal'), 'WAFProbeConfigModal');
const CrawlerConfigModal = lazyNamed(() => import('./modals/CrawlerConfigModal'), 'CrawlerConfigModal');
const ArjunConfigModal = lazyNamed(() => import('./modals/ArjunConfigModal'), 'ArjunConfigModal');
const ArjunResultsModal = lazyNamed(() => import('./modals/ArjunResultsModal'), 'ArjunResultsModal');
const X8ConfigModal = lazyNamed(() => import('./modals/X8ConfigModal'), 'X8ConfigModal');
const X8ResultsModal = lazyNamed(() => import('./modals/X8ResultsModal'), 'X8ResultsModal');
const ApplicationQuestionsModal = lazyNamed(() => import('./modals/ApplicationQuestionsModal'), 'ApplicationQuestionsModal');
const MechanismsModal = lazyNamed(() => import('./modals/MechanismsModal'), 'MechanismsModal');
const NotableObjectsModal = lazyNamed(() => import('./modals/NotableObjectsModal'), 'NotableObjectsModal');
const SecurityControlsModal = lazyNamed(() => import('./modals/SecurityControlsModal'), 'SecurityControlsModal');
const ThreatModelModal = lazyNamed(() => import('./modals/ThreatModelModal'), 'ThreatModelModal');
const FFUFConfigModal = lazyNamed(() => import('./modals/FFUFConfigModal'), 'FFUFConfigModal');
const FFUFSettingsModal = lazy(() => import('./modals/FFUFSettingsModal'));
const AddAttackVectorModal = lazy(() => import('./modals/AddAttackVectorModal'));
const AttackVectorsModal = lazy(() => import('./modals/AttackVectorsModal'));
const AttackVectorConfigureModal = lazy(() => import('./modals/AttackVectorConfigureModal'));
const PointersModal = lazy(() => import('./modals/PointersModal'));
const TriageRunModal = lazy(() => import('./modals/TriageRunModal'));
const FlowConfigureModal = lazy(() => import('./modals/FlowConfigureModal'));
const RequestFlowBuilderModal = lazy(() => import('./modals/RequestFlowBuilderModal'));
const ReplayRequestsModal = lazy(() => import('./modals/ReplayRequestsModal'));
const RequestFlowsModal = lazy(() => import('./modals/RequestFlowsModal'));
const VectorToolConfigModal = lazy(() => import('./modals/VectorToolConfigModal'));
const VectorToolResultsModal = lazy(() => import('./modals/VectorToolResultsModal'));
const WildcardToolConfigModal = lazy(() => import('./modals/WildcardToolConfigModal'));
const CompanyToolConfigModal = lazy(() => import('./modals/CompanyToolConfigModal'));
const IPPortScanConfigModal = lazy(() => import('./modals/IPPortScanConfigModal'));
const ManualCrawlResultsModal = lazy(() => import('./modals/ManualCrawlResultsModal'));
const RecordAuthFlowsModal = lazy(() => import('./modals/RecordAuthFlowsModal'));
const ManualAuthFlowModal = lazy(() => import('./modals/ManualAuthFlowModal'));
const ManageSessionsModal = lazy(() => import('./modals/ManageSessionsModal'));
const RefreshSessionModal = lazy(() => import('./modals/RefreshSessionModal'));
const SessionInvestigateModal = lazy(() => import('./modals/SessionInvestigateModal'));
const ClientIdentityPatternsModal = lazy(() => import('./modals/ClientIdentityPatternsModal'));
const PolicyAccessModal = lazy(() => import('./modals/PolicyAccessModal'));
const RoleAccessModal = lazy(() => import('./modals/RoleAccessModal'));
const DiscretionaryAccessModal = lazy(() => import('./modals/DiscretionaryAccessModal'));
const PossibleAttacksModal = lazy(() => import('./modals/PossibleAttacksModal'));
const ExtensionInstallModal = lazy(() => import('./modals/ExtensionInstallModal'));
const ManageEndpointsModal = lazy(() => import('./modals/ManageEndpointsModal'));
const EndpointScanResultsModal = lazy(() => import('./modals/EndpointScanResultsModal'));
const ExportModal = lazy(() => import('./modals/ExportModal.js'));
const ImportModal = lazy(() => import('./modals/ImportModal.js'));
// Which sections have their Config, Scan and Results built, and which category each tool belongs to.
//
// Derived from the section list rather than typed again, so wiring a new section up is adding its
// key here once the server side exists. The category is what the API routes are keyed on, so a tool
// in the wrong section would call /xss/ for a SQL scanner and get a 404 rather than a wrong answer.
// Sections whose tools share a setting that belongs to the section rather than to any one of them.
// The label is what the button says.

// How a threat model entry's test status is shown. A threat is grey until somebody has actually run
// it, green when the attack worked, red when it was run and did not, and amber when it was run and
// could not be SETTLED. The point of the colour is that a model which is still entirely grey is one
// nobody has acted on, which should be obvious at a glance without opening anything.
//
// NOT ENOUGH INFO IS NOT A REJECTION, and that distinction is the whole reason it exists. A test
// blocked by a missing precondition, an ambiguous refusal shape, or a control arm that did not pass
// is unresolved, not disproved. Filed as rejected it reads as settled and nobody looks again; left
// as untested it reads as "nobody has looked", which is a lie about work that was done. It is its
// own answer and gets its own colour.
//
// EVERY VALUE THE SERVER CAN STORE NEEDS AN ENTRY HERE. Rows written before this column existed come
// back without it, so anything unrecognised falls back to untested rather than rendering uncoloured.
// That fallback is right for a genuinely absent value and silently catastrophic for a known one: a
// status the API accepts but this map has never heard of renders as a grey "Untested" badge, with no
// error and nothing logged, asserting nobody looked at the row the operator just settled.
//
// validated carries a className instead of a plain border: a landed attack is the whole point of the
// exercise and gets the glow treatment from index.css, which owns the animation because keyframes
// cannot be expressed as an inline style. It is the only one that glows, and the empty string on the
// others is load-bearing - the accordion's style branch keys on className being FALSY to decide
// whether to set an inline border, so '' is what makes a border colour apply at all.
//
// `text` is the badge's Bootstrap foreground and is set only where the default would not read.
// bg="warning" keeps white text, which is white on #ffc107 at roughly 1.6:1 - present in the DOM and
// blank to the eye, which is the same failure as rendering the wrong status.
const THREAT_TEST_STATUS = {
  untested: { border: 'var(--border-control)', badge: 'secondary', label: 'Untested', className: '' },
  validated: { border: 'var(--success-icon)', badge: 'success', label: 'Validated', className: 'threat-validated' },
  rejected: { border: 'var(--danger-icon)', badge: 'danger', label: 'Rejected', className: '' },
  not_enough_info: { border: 'var(--warning-icon)', badge: 'warning', text: 'dark', label: 'Not Enough Info', className: '' },
};
const threatTestStatus = (status) => THREAT_TEST_STATUS[status] || THREAT_TEST_STATUS.untested;

// The filter options, and how a threat maps onto one.
//
// BOTH LISTS CARRY AN "unset" OPTION and it is checked by default like the rest. Severity and
// authenticated are each allowed to be absent - threatSeverity returns null for an unrecognised
// value and the header only renders an authentication badge for a real boolean - so without this
// option a row that has never been triaged would disappear the moment any box was unticked, and it
// would disappear silently. The rows most worth seeing are frequently the ones nobody has classified.
const THREAT_SEVERITY_FILTERS = [
  { key: 'critical', label: 'Critical' },
  { key: 'high', label: 'High' },
  { key: 'moderate', label: 'Moderate' },
  { key: 'low', label: 'Low' },
  { key: 'informational', label: 'Informational' },
  { key: 'unset', label: 'No severity set' },
];
const THREAT_AUTH_FILTERS = [
  { key: 'yes', label: 'Authenticated' },
  { key: 'no', label: 'Unauthenticated' },
  { key: 'unset', label: 'Not specified' },
];
const threatSeverityKey = (t) =>
  (threatSeverity(t.severity) ? String(t.severity).toLowerCase() : 'unset');
const threatAuthKey = (t) =>
  (typeof t.authenticated === 'boolean' ? (t.authenticated ? 'yes' : 'no') : 'unset');

// Test status, the axis that used to be a one-way "Hide rejected" switch.
//
// THE LABELS ARE READ OUT OF THREAT_TEST_STATUS rather than restated here, so renaming a status in
// one place renames it on the badge, in the accordion and in this menu together. The ORDER is
// deliberate and is not the order the statuses are defined in: validated first because it is what a
// reader is usually hunting, the two unsettled states next because they are the open work, and
// rejected last because it is the box most often unticked and the one that should be easiest to find.
const THREAT_STATUS_FILTERS = ['validated', 'not_enough_info', 'untested', 'rejected']
  .map((key) => ({ key, label: THREAT_TEST_STATUS[key].label }));

// An unrecognised or absent status collapses to 'untested' HERE BECAUSE IT ALREADY DOES ON SCREEN:
// threatTestStatus falls back to untested, so such a row is badged "Untested", and a filter that
// disagreed with the badge would leave a row labelled Untested visible after Untested was unticked.
// This is the one place the "an unknown key stays visible" rule loses, and it loses on purpose:
// matching what the operator can see beats matching what the data literally says.
const threatStatusKey = (t) => (THREAT_TEST_STATUS[t.test_status] ? t.test_status : 'untested');

// Every filter checked is the default and means "show everything", so a fresh page applies no
// filtering at all rather than an accidental subset.
const allChecked = (options) => options.reduce((acc, o) => { acc[o.key] = true; return acc; }, {});

// The three threat filters survive a refresh.
//
// Reading a settled model is a session that spans reloads, and rebuilding the same narrowing after
// every one of them is the tax that makes an operator stop narrowing at all. Stored per browser
// rather than per target, because "show me only the untested criticals" is a habit of the reader,
// not a property of the target being read.
const THREAT_FILTER_STORAGE_KEY = 'threatModelFilters';

// Read once at module load: this only feeds initial state, and re-reading on every render would be
// the same answer at a cost. The write-back effect is what keeps the stored copy current.
const readStoredThreatFilters = () => {
  try {
    const raw = localStorage.getItem(THREAT_FILTER_STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : null;
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch (error) {
    // Private mode, a cleared quota, or a value hand-edited into invalid JSON. Falling back to the
    // unfiltered default is right: the alternative is a blank section with no explanation.
    return {};
  }
};

// A stored map is merged over the all-on default rather than replacing it, which is the same reason
// the filter is a map and not a list of enabled keys: a key this build has never heard of defaults
// to VISIBLE. A map written by an older build must not silently hide a category added since.
const storedChecks = (options, stored) => {
  const base = allChecked(options);
  if (!stored || typeof stored !== 'object') return base;
  options.forEach((o) => { if (typeof stored[o.key] === 'boolean') base[o.key] = stored[o.key]; });
  return base;
};

const STORED_THREAT_FILTERS = readStoredThreatFilters();

// The rows one category will actually render, once every filter is taken into account.
//
// One helper rather than a filter written at each use site, because the category card reads the same
// list THREE times: for the "N documented" count, for the is-it-empty check, and for the map. Filter
// two of those and the count contradicts what is on screen, which is worse than not having filters.
//
// A rejected threat is a MEASURED result, not a mistake, so it is filtered rather than deleted and
// every status box starts ticked. Rejections are what stop the next person re-running a test that has
// already been settled; they are only noise once you have read them.
//
// THIS WAS A ONE-WAY "Hide rejected" SWITCH AND IS NOW A FOUR-OPTION FILTER. The switch could express
// exactly one question, "hide the settled rows", and the questions operators actually ask are
// narrower: show me only the open work (untested plus not_enough_info), or only what landed
// (validated). Neither was reachable before, and not_enough_info in particular was deliberately
// unhideable, which meant the amber rows could not be isolated either.
//
// THE COUNT LESSON FROM THE SWITCH SURVIVES THE CHANGE and is why the per-card counts below are split
// by which filter did the hiding. That number once read "1 rejected hidden" on a category holding
// zero rejected threats, because it was really `total - visible` printed under a label that named one
// filter. Attribute every hidden row to the filter that ACTUALLY hid it, or print no number at all.
const visibleThreats = (list, statusOn, severityOn, authOn) =>
  (list || []).filter((t) => {
    if (statusOn && statusOn[threatStatusKey(t)] === false) return false;
    // An absent filter map means the caller has not narrowed on that axis, which shows everything.
    if (severityOn && severityOn[threatSeverityKey(t)] === false) return false;
    if (authOn && authOn[threatAuthKey(t)] === false) return false;
    return true;
  });

// Severity, as rendered in the accordion header. Explicit hex rather than Bootstrap contextual
// colours because bg="warning" and bg="danger" are the same two colours the test-status badge and
// the glow already use, and three different meanings sharing two colours is unreadable at a glance.
// An unset severity renders nothing at all: a missing triage decision must not look like a low one.
// Every threat cites one entry from the Possible Attacks catalogue. Resolving the name here rather
// than reading a stored copy means renaming an attack in attacks.js updates every threat that cites
// it, and a threat whose attack id no longer exists degrades to its own descriptor instead of
// rendering a dangling label.
let ATTACK_NAME_BY_ID = {};
let attackCatalogLoadPromise = null;
const loadAttackNameCatalog = () => {
  if (!attackCatalogLoadPromise) {
    attackCatalogLoadPromise = import('./data/attacks')
      .then((mod) => {
        const list = mod.attacks || [];
        ATTACK_NAME_BY_ID = list.reduce((acc, a) => { acc[a.id] = a.name; return acc; }, {});
        return ATTACK_NAME_BY_ID;
      })
      .catch(() => ATTACK_NAME_BY_ID);
  }
  return attackCatalogLoadPromise;
};

// "Cross-Site Scripting (XSS) - Product Search on Search Query": the attack first, because that is
// what the reader is scanning for, then what makes this instance of it specific.
const threatTitle = (threat) => {
  const specific = `${threat.mechanism || 'Unnamed mechanism'}${threat.target_object ? ` on ${threat.target_object}` : ''}`;
  // A catalogue citation resolves through the local catalogue so renames propagate without a
  // refetch; an ad hoc name is carried on the threat itself. attack_name is the API's own
  // resolution of the same pair and backs both up.
  if (threat.attack_id && !ATTACK_NAME_BY_ID[threat.attack_id]) { loadAttackNameCatalog(); }
  const attackName = ATTACK_NAME_BY_ID[threat.attack_id] || threat.attack_custom_name || threat.attack_name || '';
  return attackName ? `${attackName} - ${specific}` : specific;
};

// How many flows the threat-mapping picker offers. Same number the Request Flows modal fetches with,
// so the two screens cannot disagree about which flows exist. A target with more than this gets told
// it is looking at a subset rather than being left to conclude a flow was never recorded.
const THREAT_FLOW_LIMIT = 200;

const THREAT_SEVERITY = {
  critical:      { label: 'Critical',      bg: 'var(--sev-critical-bg)', fg: 'var(--sev-critical-fg)' },
  high:          { label: 'High',          bg: 'var(--sev-high-bg)', fg: 'var(--sev-high-fg)' },
  moderate:      { label: 'Moderate',      bg: 'var(--sev-medium-bg)', fg: 'var(--sev-medium-fg)' },
  low:           { label: 'Low',           bg: 'var(--sev-low-bg)', fg: 'var(--sev-low-fg)' },
  informational: { label: 'Informational', bg: 'var(--sev-info-bg)', fg: 'var(--sev-info-fg)' },
};
const threatSeverity = (v) => THREAT_SEVERITY[String(v || '').toLowerCase()] || null;

const VECTOR_TOOL_CATEGORY = new Map(
  ATTACK_TOOL_SECTIONS
    .filter((section) => WIRED_CATEGORIES.includes(section.key))
    .flatMap((section) => section.tools.map((tool) => [tool.key, section.key])),
);

// The insertion points the card shows even when the coverage endpoint does not name them, in the
// order they are displayed. The server is still the authority on COUNTS; this list only decides
// which columns exist, so a point the API has not learned about yet reads a truthful zero instead
// of vanishing. `fragment` is the case that needs it: an API build predating the fragment column
// cannot hold a single fragment vector, so zero is the correct figure there either way.
const VECTOR_INSERTION_POINTS = ['query', 'body', 'header', 'cookie', 'path', 'fragment'];

// `fragment` is displayed as "Hash Fragment" because "fragment" alone reads as a fragment of
// anything. The rest are title-cased from the raw value rather than listed, so a point added on the
// server side gets a sensible label without a matching client change, which is the failure the
// coverage card already guards against for counts.
const VECTOR_INSERTION_POINT_LABELS = { fragment: 'Hash' };
const insertionPointLabel = (point) => {
  const raw = String(point || '').trim();
  if (!raw) return '';
  if (VECTOR_INSERTION_POINT_LABELS[raw]) return VECTOR_INSERTION_POINT_LABELS[raw];
  return raw
    .split(/[\s_-]+/)
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
};

// The reflection metric row, in the order it is read: what to test first, then what came back
// harmless, then the four separate reasons the framework does not know.
//
// GET /attack-vectors/{id}/reflection-probe/status, in the words this card reads it in.
//
// The translation is here rather than spread through the render, because the server's shape and the
// card's shape are genuinely different things and each is right for its side: the server answers
// with status_counts, grade_counts and the latest run, and the card asks "how many of each" and "is
// it moving". Two names for one number is how they drifted the first time.
//
// A target that has never been probed has NO run object, and that is not an error: the counts are
// still returned, so the card can say 148 not probed before the button has ever been pressed. The
// distinction it must never lose is "never asked" against "asked and found nothing", which is the
// whole reason the not_probed column exists.
const normalizeReflectionStatus = (data) => {
  const d = data || {};
  const run = d.run || null;
  return {
    grades: d.grade_counts || {},
    // The same grades BY INSERTION POINT, which is what lets the Consolidate card mark WHERE a live
    // candidate is. A global "3 high" says the target has something worth chasing and not where to
    // go next.
    grades_by_point: d.grade_counts_by_point || {},
    by_status: d.status_counts || {},
    // Vectors this probe structurally cannot answer for, by insertion point. It is empty on a
    // current api build, because cookie, header and body are probed now too. It is kept because
    // the server still computes it from the planner's own list: if that list ever shrinks again,
    // the gap comes back as a number rather than as a table of negatives nobody measured.
    //
    // A vector the probe DECLINED to send is not in here. It has a row, reading is_credential or
    // probe_refused, which is a stronger statement than a gap.
    unprobed_points: d.unprobed_points || {},
    running: !!run && run.status === 'running',
    cancelling: !!run && !!run.cancel_requested,
    // Which of the two passes is going: 'passive' reads stored exchanges and sends nothing,
    // 'active' sends the canaries. Empty once the run is over.
    phase: run ? (run.phase || '') : '',
    // How many inputs the passive pass found echoed with no request sent.
    passive_reflections: run ? (run.passive_reflections ?? 0) : 0,
    progress: run ? { done: run.completed_probes ?? 0, total: run.total_probes ?? 0 } : null,
    // A run that failed carries its reason. Surfaced rather than logged: the counts beside it are
    // then a partial measurement, and a partial measurement read as a complete one is a false clean.
    run_error: run && run.error ? String(run.error) : null,
    run_status: run ? run.status : null,
    run_id: run ? run.run_id : null,
  };
};

const ConfigUploadModal = lazy(() => import('./modals/ConfigUploadModal.js'));
const APIIntegrationModal = lazy(() => import('./modals/APIIntegrationModal.js'));
const GoogleDorkingModal = lazy(() => import('./modals/GoogleDorkingModal.js'));
const MetaDataModal = lazy(() => import('./modals/MetaDataModal.js'));
const ConfigureMetaDataModal = lazy(() => import('./modals/ConfigureMetaDataModal.js'));
const ROIReport = lazy(() => import('./components/ROIReport'));
// Lazy because it ships its own markdown renderer and nobody opens the reader on page load. Nothing
// of it, code or content, is paid for until the book icon is clicked.

// URLToolCard and FlowCardMetric moved to client/src/workspace/shared/ in Area 1c.

const URL_CRAWLER_KEYS = new Set(['waybackurls', 'gau-url', 'linkfinder-url', 'katana-url', 'gospider-url']);

const PAGE_TITLES = { 'global-scans': 'Global scans', 'knowledge-base': 'Knowledge base', docs: 'Docs', workflows: 'Workflows', tools: 'Tools', activity: 'Activity', ai: 'AI mode' };

function App() {
  const [showScanHistoryModal, setShowScanHistoryModal] = useState(false);
  const [runHistoryModal, setRunHistoryModal] = useState(null);
  const [amassResultsTab, setAmassResultsTab] = useState(null);
  const [scanHistory, setScanHistory] = useState([]);
  const [dnsRecords, setDnsRecords] = useState([]);
  const [showModal, setShowModal] = useState(false);
  const [practiceOpen, setPracticeOpen] = useState(false);
  const [showExportModal, setShowExportModal] = useState(false);
  const [exportInitialSelectedIds, setExportInitialSelectedIds] = useState(null);
  const [showImportModal, setShowImportModal] = useState(false);
  const [showConfigUploadModal, setShowConfigUploadModal] = useState(false);
  const [configUploadFileType, setConfigUploadFileType] = useState('burp');
  const [methodChooserIntent, setMethodChooserIntent] = useState(null);
  const [showAPIIntegrationModal, setShowAPIIntegrationModal] = useState(false);
  const [selections, setSelections] = useState({
    type: 'Wildcard',
    inputText: '',
  });
  const [scopeTargets, setScopeTargets] = useState([]);
  const [targetsLoaded, setTargetsLoaded] = useState(false);
  const [targetsLoadError, setTargetsLoadError] = useState(false);
  const [activeTarget, setActiveTarget] = useState(null);
  const [amassScans, setAmassScans] = useState([]);
  const [errorMessage, setErrorMessage] = useState('');
  const { route, navigate, replace, lastWorkspaceHash, navReasonRef } = useHashRoute();
  const userTargetSwitchRef = useRef(false);
  const routeDrivenTargetRef = useRef(null);
  // Section a job link asked for, used once when the target it belongs to becomes active.
  const linkedSectionHashRef = useRef(null);
  const prevActiveTargetIdRef = useRef(null);
  const [childTargetsBySection, setChildTargetsBySection] = useState({});
  const [globalScansInitialTargetIds, setGlobalScansInitialTargetIds] = useState(null);
  const [customWorkflows, setCustomWorkflows] = useState([]);

  const fetchCustomWorkflows = useCallback(async () => {
    try {
      const res = await fetch('/api/workflows');
      if (!res.ok) return;
      const data = await res.json();
      if (Array.isArray(data)) setCustomWorkflows(data);
    } catch {
      // non-fatal
    }
  }, []);

  useEffect(() => {
    fetchCustomWorkflows();
  }, [fetchCustomWorkflows]);

  const activeWorkflowDef = useMemo(() => {
    if (!activeTarget) return null;
    const key = workflowForTargetType(activeTarget.type);
    const matched = activeTarget.workflow_id
      ? customWorkflows.find((w) => w.id === activeTarget.workflow_id && w.base === key) || null
      : null;
    return resolveEffectiveWorkflow(key, matched);
  }, [activeTarget, customWorkflows]);
  const [mostRecentAmassScanStatus, setMostRecentAmassScanStatus] = useState(null);
  const [mostRecentAmassScan, setMostRecentAmassScan] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [amassIntelScans, setAmassIntelScans] = useState([]);
  const [mostRecentAmassIntelScanStatus, setMostRecentAmassIntelScanStatus] = useState(null);
  const [mostRecentAmassIntelScan, setMostRecentAmassIntelScan] = useState(null);
  const [isAmassIntelScanning, setIsAmassIntelScanning] = useState(false);
  const [showAmassIntelResultsModal, setShowAmassIntelResultsModal] = useState(false);
  const [showAmassIntelHistoryModal, setShowAmassIntelHistoryModal] = useState(false);
  const [amassIntelNetworkRanges, setAmassIntelNetworkRanges] = useState([]);
  const [metabigorNetworkRanges, setMetabigorNetworkRanges] = useState([]);
  const [subdomains, setSubdomains] = useState([]);
  const [cloudDomains, setCloudDomains] = useState([]);
  const pendingToastRef = useRef({ title: 'Success', message: '', variant: 'success' });
  const setToastTitle = useCallback((t) => {
    pendingToastRef.current.title = t;
  }, []);
  const setToastMessage = useCallback((m) => {
    pendingToastRef.current.message = m;
  }, []);
  const setToastVariant = useCallback((v) => {
    pendingToastRef.current.variant = v;
  }, []);
  const setShowToast = useCallback((val) => {
    if (!val) return;
    if (typeof val === 'string') {
      pushGlobalToast({ message: val, variant: 'info' });
      return;
    }
    if (typeof val === 'object') {
      pushGlobalToast(val);
      return;
    }
    const { title, message, variant } = pendingToastRef.current;
    pushGlobalToast({
      title: title || '',
      message: message || '',
      variant: variant || 'success',
    });
    pendingToastRef.current = { title: 'Success', message: '', variant: 'success' };
  }, []);
  const [showInfraModal, setShowInfraModal] = useState(false);
  const [httpxScans, setHttpxScans] = useState([]);
  const [mostRecentHttpxScanStatus, setMostRecentHttpxScanStatus] = useState(null);
  const [mostRecentHttpxScan, setMostRecentHttpxScan] = useState(null);
  const [isHttpxScanning, setIsHttpxScanning] = useState(false);
  const [showHttpxResultsModal, setShowHttpxResultsModal] = useState(false);
  const [gauScans, setGauScans] = useState([]);
  const [mostRecentGauScanStatus, setMostRecentGauScanStatus] = useState(null);
  const [mostRecentGauScan, setMostRecentGauScan] = useState(null);
  const [isGauScanning, setIsGauScanning] = useState(false);
  const [showGauResultsModal, setShowGauResultsModal] = useState(false);
  const [sublist3rScans, setSublist3rScans] = useState([]);
  const [mostRecentSublist3rScanStatus, setMostRecentSublist3rScanStatus] = useState(null);
  const [mostRecentSublist3rScan, setMostRecentSublist3rScan] = useState(null);
  const [isSublist3rScanning, setIsSublist3rScanning] = useState(false);
  const [showSublist3rResultsModal, setShowSublist3rResultsModal] = useState(false);
  const [assetfinderScans, setAssetfinderScans] = useState([]);
  const [mostRecentAssetfinderScanStatus, setMostRecentAssetfinderScanStatus] = useState(null);
  const [mostRecentAssetfinderScan, setMostRecentAssetfinderScan] = useState(null);
  const [isAssetfinderScanning, setIsAssetfinderScanning] = useState(false);
  const [showAssetfinderResultsModal, setShowAssetfinderResultsModal] = useState(false);
  const [showCTLResultsModal, setShowCTLResultsModal] = useState(false);
  const [ctlScans, setCTLScans] = useState([]);
  const [isCTLScanning, setIsCTLScanning] = useState(false);
  const [mostRecentCTLScan, setMostRecentCTLScan] = useState(null);
  const [mostRecentCTLScanStatus, setMostRecentCTLScanStatus] = useState(null);
  const [showSubfinderResultsModal, setShowSubfinderResultsModal] = useState(false);
  const [subfinderScans, setSubfinderScans] = useState([]);
  const [mostRecentSubfinderScanStatus, setMostRecentSubfinderScanStatus] = useState(null);
  const [mostRecentSubfinderScan, setMostRecentSubfinderScan] = useState(null);
  const [isSubfinderScanning, setIsSubfinderScanning] = useState(false);
  const [showShuffleDNSResultsModal, setShowShuffleDNSResultsModal] = useState(false);
  const [shuffleDNSScans, setShuffleDNSScans] = useState([]);
  const [mostRecentShuffleDNSScanStatus, setMostRecentShuffleDNSScanStatus] = useState(null);
  const [mostRecentShuffleDNSScan, setMostRecentShuffleDNSScan] = useState(null);
  const [isShuffleDNSScanning, setIsShuffleDNSScanning] = useState(false);
  const [showReconResultsModal, setShowReconResultsModal] = useState(false);
  const [consolidatedSubdomains, setConsolidatedSubdomains] = useState([]);
  const [isConsolidating, setIsConsolidating] = useState(false);
  const [consolidatedCount, setConsolidatedCount] = useState(0);
  const [consolidatedCompanyDomains, setConsolidatedCompanyDomains] = useState([]);
  const [consolidatedCompanyDomainsCount, setConsolidatedCompanyDomainsCount] = useState(0);
  const [isConsolidatingCompanyDomains, setIsConsolidatingCompanyDomains] = useState(false);
  const [consolidatedNetworkRanges, setConsolidatedNetworkRanges] = useState([]);
  const [consolidatedNetworkRangesCount, setConsolidatedNetworkRangesCount] = useState(0);
  const [isConsolidatingNetworkRanges, setIsConsolidatingNetworkRanges] = useState(false);
  const [isConsolidatingAttackSurface, setIsConsolidatingAttackSurface] = useState(false);
  const [isInvestigatingFQDNs, setIsInvestigatingFQDNs] = useState(false);
  const [consolidatedAttackSurfaceResult, setConsolidatedAttackSurfaceResult] = useState(null);
  const [attackSurfaceASNsCount, setAttackSurfaceASNsCount] = useState(0);
  const [attackSurfaceNetworkRangesCount, setAttackSurfaceNetworkRangesCount] = useState(0);
  const [attackSurfaceIPAddressesCount, setAttackSurfaceIPAddressesCount] = useState(0);
  const [attackSurfaceLiveWebServersCount, setAttackSurfaceLiveWebServersCount] = useState(0);
  const [attackSurfaceCloudAssetsCount, setAttackSurfaceCloudAssetsCount] = useState(0);
  const [attackSurfaceFQDNsCount, setAttackSurfaceFQDNsCount] = useState(0);
  const [showUniqueSubdomainsModal, setShowUniqueSubdomainsModal] = useState(false);
  const [showConfigureHttpxModal, setShowConfigureHttpxModal] = useState(false);
  const [httpxScanConfig, setHttpxScanConfig] = useState(null);
  const [mostRecentCeWLScanStatus, setMostRecentCeWLScanStatus] = useState(null);
  const [mostRecentCeWLScan, setMostRecentCeWLScan] = useState(null);
  const [isCeWLScanning, setIsCeWLScanning] = useState(false);
  const [showCeWLResultsModal, setShowCeWLResultsModal] = useState(false);
  const [cewlScans, setCeWLScans] = useState([]);
  const [mostRecentShuffleDNSCustomScan, setMostRecentShuffleDNSCustomScan] = useState(null);
  const [mostRecentShuffleDNSCustomScanStatus, setMostRecentShuffleDNSCustomScanStatus] = useState(null);
  const [showGoSpiderResultsModal, setShowGoSpiderResultsModal] = useState(false);
  const [gospiderScans, setGoSpiderScans] = useState([]);
  const [mostRecentGoSpiderScanStatus, setMostRecentGoSpiderScanStatus] = useState(null);
  const [mostRecentGoSpiderScan, setMostRecentGoSpiderScan] = useState(null);
  const [isGoSpiderScanning, setIsGoSpiderScanning] = useState(false);
  const [showSubdomainizerResultsModal, setShowSubdomainizerResultsModal] = useState(false);
  const [subdomainizerScans, setSubdomainizerScans] = useState([]);
  const [mostRecentSubdomainizerScanStatus, setMostRecentSubdomainizerScanStatus] = useState(null);
  const [mostRecentSubdomainizerScan, setMostRecentSubdomainizerScan] = useState(null);
  const [isSubdomainizerScanning, setIsSubdomainizerScanning] = useState(false);
  const [nucleiScreenshotScans, setNucleiScreenshotScans] = useState([]);
  const [mostRecentNucleiScreenshotScanStatus, setMostRecentNucleiScreenshotScanStatus] = useState(null);
  const [mostRecentNucleiScreenshotScan, setMostRecentNucleiScreenshotScan] = useState(null);
  const [isNucleiScreenshotScanning, setIsNucleiScreenshotScanning] = useState(false);
  const [investigateScans, setInvestigateScans] = useState([]);
  const [mostRecentInvestigateScanStatus, setMostRecentInvestigateScanStatus] = useState(null);
  const [mostRecentInvestigateScan, setMostRecentInvestigateScan] = useState(null);
  const [isInvestigateScanning, setIsInvestigateScanning] = useState(false);
  const [targetURLs, setTargetURLs] = useState([]);
  const [showROIReport, setShowROIReport] = useState(false);
  const [selectedTargetURL, setSelectedTargetURL] = useState(null);
  const [shuffleDNSCustomScans, setShuffleDNSCustomScans] = useState([]);
  const [showSettingsModal, setShowSettingsModal] = useState(false);
  const [showAccountSecurityModal, setShowAccountSecurityModal] = useState(false);
  const [showTeamAdminModal, setShowTeamAdminModal] = useState(false);
  const [accessModalTarget, setAccessModalTarget] = useState(null);
  const [toolsInitialUrls, setToolsInitialUrls] = useState('');
  const clearToolsInitialUrls = useCallback(() => setToolsInitialUrls(''), []);
  const [, setAutoScanTargetId] = useState(null);
  const [, setAutoScanSessionId] = useState(null);
  const startAutoScanRef = useRef(null);
  const openAutoScanHistoryRef = useRef(null);
  const toolPreferences = useToolPreferencesState(activeTarget?.id || null);
  const autoScan = useAutoScanState({
    activeTarget,
    consolidatedSubdomains,
    mostRecentHttpxScan,
    turnedOff: toolPreferences.turnedOffMap,
    workflow: activeWorkflowDef,
    startAutoScan: () => startAutoScanRef.current?.(),
    onOpenAutoScanHistory: () => openAutoScanHistoryRef.current?.(),
  });
  const isAutoScanning = autoScan.isRunning;
  const isAutoScanPaused = autoScan.isPaused;
  const isAutoScanPausing = autoScan.isPausing;
  const isAutoScanCancelling = autoScan.isCancelling;
  const autoScanCurrentStep = autoScan.currentStep;
  const autoScanSessionId = autoScan.sessionId;
  // Compatibility no-op setters for legacy helpers; useAutoScanState is the single source of truth.
  const setIsAutoScanning = useCallback(() => {}, []);
  const setAutoScanCurrentStep = useCallback(() => {}, []);
  const setIsAutoScanPaused = useCallback(() => {}, []);
  const setIsAutoScanPausing = useCallback(() => {}, []);
  const setIsAutoScanCancelling = useCallback(() => {}, []);
  const [showAutoScanHistoryModal, setShowAutoScanHistoryModal] = useState(false);
  const [autoScanSessions, setAutoScanSessions] = useState([]);

  const [showNotesModal, setShowNotesModal] = useState(false);
  const [isWildfireRunning, setIsWildfireRunning] = useState(false);
  const [, setWildfireCancelled] = useState(false);
  const [wildfireProgress, setWildfireProgress] = useState(null);
  const wildfireCancelledRef = useRef(false);

  // Slowburn state
  const [isSlowburnRunning, setIsSlowburnRunning] = useState(false);
  const [slowburnProgress, setSlowburnProgress] = useState(null);
  const slowburnCancelledRef = useRef(false);
  const activeTargetRef = useRef(null);
  const scopeTargetsRef = useRef([]);
  const httpxScanConfigRef = useRef(null);
  activeTargetRef.current = activeTarget;
  scopeTargetsRef.current = scopeTargets;
  httpxScanConfigRef.current = httpxScanConfig;

  const [ctlCompanyScans, setCTLCompanyScans] = useState([]);
  const [mostRecentCTLCompanyScanStatus, setMostRecentCTLCompanyScanStatus] = useState(null);
  const [mostRecentCTLCompanyScan, setMostRecentCTLCompanyScan] = useState(null);
  const [isCTLCompanyScanning, setIsCTLCompanyScanning] = useState(false);
  const [showCTLCompanyResultsModal, setShowCTLCompanyResultsModal] = useState(false);
  const [showCTLCompanyHistoryModal, setShowCTLCompanyHistoryModal] = useState(false);
  const [metabigorCompanyScans, setMetabigorCompanyScans] = useState([]);
  const [mostRecentMetabigorCompanyScanStatus, setMostRecentMetabigorCompanyScanStatus] = useState(null);
  const [mostRecentMetabigorCompanyScan, setMostRecentMetabigorCompanyScan] = useState(null);
  const [isMetabigorCompanyScanning, setIsMetabigorCompanyScanning] = useState(false);
  const [showMetabigorCompanyResultsModal, setShowMetabigorCompanyResultsModal] = useState(false);
  const [showMetabigorCompanyHistoryModal, setShowMetabigorCompanyHistoryModal] = useState(false);
  const [googleDorkingScans, setGoogleDorkingScans] = useState([]);
  const [mostRecentGoogleDorkingScanStatus, setMostRecentGoogleDorkingScanStatus] = useState(null);
  const [mostRecentGoogleDorkingScan, setMostRecentGoogleDorkingScan] = useState(null);
  const [isGoogleDorkingScanning, setIsGoogleDorkingScanning] = useState(false);
  const [showGoogleDorkingResultsModal, setShowGoogleDorkingResultsModal] = useState(false);
  const [showGoogleDorkingManualModal, setShowGoogleDorkingManualModal] = useState(false);
  const [googleDorkingDomains, setGoogleDorkingDomains] = useState([]);
  const [googleDorkingError, setGoogleDorkingError] = useState('');
  const [settingsModalInitialTab, setSettingsModalInitialTab] = useState('rate-limits');
  const [showReverseWhoisResultsModal, setShowReverseWhoisResultsModal] = useState(false);
  const [showReverseWhoisManualModal, setShowReverseWhoisManualModal] = useState(false);
  const [reverseWhoisDomains, setReverseWhoisDomains] = useState([]);
  const [reverseWhoisError, setReverseWhoisError] = useState('');
  const [securityTrailsCompanyScans, setSecurityTrailsCompanyScans] = useState([]);
  const [mostRecentSecurityTrailsCompanyScan, setMostRecentSecurityTrailsCompanyScan] = useState(null);
  const [mostRecentSecurityTrailsCompanyScanStatus, setMostRecentSecurityTrailsCompanyScanStatus] = useState(null);
  const [isSecurityTrailsCompanyScanning, setIsSecurityTrailsCompanyScanning] = useState(false);
  const [showSecurityTrailsCompanyResultsModal, setShowSecurityTrailsCompanyResultsModal] = useState(false);
  // Add state for history modal
  const [showSecurityTrailsCompanyHistoryModal, setShowSecurityTrailsCompanyHistoryModal] = useState(false);
  const [hasSecurityTrailsApiKey, setHasSecurityTrailsApiKey] = useState(false);
  const [showCensysCompanyResultsModal, setShowCensysCompanyResultsModal] = useState(false);
  const [showCensysCompanyHistoryModal, setShowCensysCompanyHistoryModal] = useState(false);
  const [censysCompanyScans, setCensysCompanyScans] = useState([]);
  const [mostRecentCensysCompanyScan, setMostRecentCensysCompanyScan] = useState(null);
  const [mostRecentCensysCompanyScanStatus, setMostRecentCensysCompanyScanStatus] = useState(null);
  const [isCensysCompanyScanning, setIsCensysCompanyScanning] = useState(false);
  const [hasCensysApiKey, setHasCensysApiKey] = useState(false);
  const [showGitHubReconResultsModal, setShowGitHubReconResultsModal] = useState(false);
  const [showGitHubReconHistoryModal, setShowGitHubReconHistoryModal] = useState(false);
  const [gitHubReconScans, setGitHubReconScans] = useState([]);
  const [mostRecentGitHubReconScan, setMostRecentGitHubReconScan] = useState(null);
  const [mostRecentGitHubReconScanStatus, setMostRecentGitHubReconScanStatus] = useState(null);
  const [isGitHubReconScanning, setIsGitHubReconScanning] = useState(false);
  const [hasGitHubApiKey, setHasGitHubApiKey] = useState(false);
  const [showShodanCompanyResultsModal, setShowShodanCompanyResultsModal] = useState(false);
  const [showShodanCompanyHistoryModal, setShowShodanCompanyHistoryModal] = useState(false);
  const [shodanCompanyScans, setShodanCompanyScans] = useState([]);
  const [mostRecentShodanCompanyScan, setMostRecentShodanCompanyScan] = useState(null);
  const [mostRecentShodanCompanyScanStatus, setMostRecentShodanCompanyScanStatus] = useState(null);
  const [isShodanCompanyScanning, setIsShodanCompanyScanning] = useState(false);
  const [hasShodanApiKey, setHasShodanApiKey] = useState(false);
  const [showAddWildcardTargetsModal, setShowAddWildcardTargetsModal] = useState(false);
  const [trimKind, setTrimKind] = useState(null);
  const [rootDomainsByTool, setRootDomainsByTool] = useState({});
  const [showLiveWebServersResultsModal, setShowLiveWebServersResultsModal] = useState(false);
  const [showAmassEnumConfigModal, setShowAmassEnumConfigModal] = useState(false);
  const [amassEnumSelectedDomainsCount, setAmassEnumSelectedDomainsCount] = useState(0);
  const [amassEnumScannedDomainsCount, setAmassEnumScannedDomainsCount] = useState(0);

  const [amassEnumWildcardDomainsCount, setAmassEnumWildcardDomainsCount] = useState(0);
  const [showAmassEnumCompanyResultsModal, setShowAmassEnumCompanyResultsModal] = useState(false);
  const [showAmassEnumCompanyHistoryModal, setShowAmassEnumCompanyHistoryModal] = useState(false);
  const [amassEnumCompanyScans, setAmassEnumCompanyScans] = useState([]);
  const [mostRecentAmassEnumCompanyScan, setMostRecentAmassEnumCompanyScan] = useState(null);
  const [mostRecentAmassEnumCompanyScanStatus, setMostRecentAmassEnumCompanyScanStatus] = useState(null);
  const [isAmassEnumCompanyScanning, setIsAmassEnumCompanyScanning] = useState(false);
  const [amassEnumCompanyCloudDomains, setAmassEnumCompanyCloudDomains] = useState([]);
  const [amassIntelSelectedNetworkRangesCount, setAmassIntelSelectedNetworkRangesCount] = useState(0);
  const [showDNSxConfigModal, setShowDNSxConfigModal] = useState(false);
  // Removed unused DNSx wildcard targets variable - replaced with domains count below
  const [ipPortScans, setIPPortScans] = useState([]);
  const [mostRecentIPPortScan, setMostRecentIPPortScan] = useState(null);
  const [mostRecentIPPortScanStatus, setMostRecentIPPortScanStatus] = useState(null);
  const [isIPPortScanning, setIsIPPortScanning] = useState(false);
  const [MetaDataScans, setMetaDataScans] = useState([]);
  const [mostRecentMetaDataScanStatus, setMostRecentMetaDataScanStatus] = useState(null);
  const [mostRecentMetaDataScan, setMostRecentMetaDataScan] = useState(null);
  const [isMetaDataScanning, setIsMetaDataScanning] = useState(false);
  const [showMetaDataModal, setShowMetaDataModal] = useState(false);
  const [showConfigureMetaDataModal, setShowConfigureMetaDataModal] = useState(false);

  // G1.7: react-query backs the heavy target-urls reads (Metadata / ROI / Metadata-config). Each
  // query is enabled only while its modal is open and is keyed to the active target, so switching
  // targets cancels the in-flight request (no stale overwrites), concurrent callers de-dup, and
  // reopening is cache-fast. Results are mirrored into the shared `targetURLs` state the modals
  // already consume, so the modals stay unchanged. Optimistic edits (delete / scan-complete) go
  // through the wrapped setters below so the cache stays in sync with the mirror.
  const queryClient = useQueryClient();

  const wildcardLeanQuery = useTargetURLs(activeTarget?.id, {
    projection: 'lean',
    enabled: activeTarget?.type === 'Wildcard',
  });
  const screenshotCount = useMemo(() => {
    if (activeTarget?.type !== 'Wildcard') return null;
    if (!Array.isArray(wildcardLeanQuery.data)) return null;
    return wildcardLeanQuery.data.filter((u) => Boolean(u?.has_screenshot)).length;
  }, [activeTarget?.type, wildcardLeanQuery.data]);

  const configureMetaDataQuery = useTargetURLs(activeTarget?.id, {
    projection: 'lean',
    enabled: showConfigureMetaDataModal,
  });
  const metaDataQuery = useTargetURLs(activeTarget?.id, {
    projection: 'meta',
    enabled: showMetaDataModal,
  });
  const roiReportQuery = useTargetURLs(activeTarget?.id, {
    projection: 'no-screenshot',
    enabled: showROIReport,
  });

  useEffect(() => {
    if (showMetaDataModal && metaDataQuery.data) {
      setTargetURLs(metaDataQuery.data);
    }
  }, [showMetaDataModal, metaDataQuery.data]);

  useEffect(() => {
    if (showROIReport && roiReportQuery.data) {
      setTargetURLs(roiReportQuery.data);
    }
  }, [showROIReport, roiReportQuery.data]);

  // Wrapped setters for the modals that edit the list optimistically (delete a row, or the
  // scan-complete refresh): update the shared mirror AND the matching react-query cache entry so
  // reopening the screen doesn't resurrect a just-deleted row from a stale cache.
  const setMetaDataTargetURLs = useCallback((value) => {
    setTargetURLs(value);
    if (activeTarget?.id) {
      queryClient.setQueryData(targetURLsKey(activeTarget.id, 'meta'), value);
    }
  }, [activeTarget, queryClient]);

  const setRoiTargetURLs = useCallback((value) => {
    setTargetURLs(value);
    if (activeTarget?.id) {
      queryClient.setQueryData(targetURLsKey(activeTarget.id, 'no-screenshot'), value);
    }
  }, [activeTarget, queryClient]);

  // G1.9: cancel every scheduled scan poll when the active target changes (or on unmount). React
  // runs all effect cleanups before any setups in a commit, so this fires before the monitor
  // effects below restart polling for the new target - the previous target's recursive
  // setTimeout chains (now routed through the cancelable pollTimeout) stop instead of leaking and
  // racing. This bounds the live-timer count regardless of how many times the user switches.
  useEffect(() => {
    return () => {
      cancelAllScanPolls();
      // No load effect clears these for the next target; it sets them again for a run that is still going.
      setIsNucleiScanning(false);
      setIsWildcardNucleiScanning(false);
      setIsIPPortScanning(false);
      setIsAmassEnumCompanyScanning(false);
      setIsDNSxCompanyScanning(false);
    };
  }, [activeTarget]);

  const [metaDataScanConfigs, setMetaDataScanConfigs] = useState({});
  const [companyMetaDataScans, setCompanyMetaDataScans] = useState([]);
  const [mostRecentCompanyMetaDataScanStatus, setMostRecentCompanyMetaDataScanStatus] = useState(null);
  const [mostRecentCompanyMetaDataScan, setMostRecentCompanyMetaDataScan] = useState(null);
  const [isCompanyMetaDataScanning, setIsCompanyMetaDataScanning] = useState(false);
  const [companyMetaDataResults, setCompanyMetaDataResults] = useState([]);

  // DNSx Company scan state variables
  const [dnsxSelectedDomainsCount, setDnsxSelectedDomainsCount] = useState(0);
  const [dnsxScannedDomainsCount, setDnsxScannedDomainsCount] = useState(0);

  const [dnsxWildcardDomainsCount, setDnsxWildcardDomainsCount] = useState(0);
  const [showDNSxCompanyResultsModal, setShowDNSxCompanyResultsModal] = useState(false);
  const [showDNSxCompanyHistoryModal, setShowDNSxCompanyHistoryModal] = useState(false);
  const [dnsxCompanyScans, setDnsxCompanyScans] = useState([]);
  const [mostRecentDNSxCompanyScan, setMostRecentDNSxCompanyScan] = useState(null);
  const [mostRecentDNSxCompanyScanStatus, setMostRecentDNSxCompanyScanStatus] = useState(null);
  const [isDNSxCompanyScanning, setIsDNSxCompanyScanning] = useState(false);
  const [dnsxCompanyDnsRecords, setDnsxCompanyDnsRecords] = useState([]);

  const [cloudEnumScans, setCloudEnumScans] = useState([]);
  const [mostRecentCloudEnumScanStatus, setMostRecentCloudEnumScanStatus] = useState(null);
  const [mostRecentCloudEnumScan, setMostRecentCloudEnumScan] = useState(null);
  const [isCloudEnumScanning, setIsCloudEnumScanning] = useState(false);
  const [showCloudEnumResultsModal, setShowCloudEnumResultsModal] = useState(false);
  const [showCloudEnumHistoryModal, setShowCloudEnumHistoryModal] = useState(false);
  const [showCloudEnumConfigModal, setShowCloudEnumConfigModal] = useState(false);
  const [showNucleiConfigModal, setShowNucleiConfigModal] = useState(false);
  const [nucleiScans, setNucleiScans] = useState([]);
  const [mostRecentNucleiScan, setMostRecentNucleiScan] = useState(null);
  const [mostRecentNucleiScanStatus, setMostRecentNucleiScanStatus] = useState(null);
  const [isNucleiScanning, setIsNucleiScanning] = useState(false);
  const [nucleiConfig, setNucleiConfig] = useState(null);
  const [showNucleiResultsModal, setShowNucleiResultsModal] = useState(false);
  const [showNucleiHistoryModal, setShowNucleiHistoryModal] = useState(false);
  const [activeNucleiScan, setActiveNucleiScan] = useState(null);

  const [showWildcardNucleiConfigModal, setShowWildcardNucleiConfigModal] = useState(false);
  const [wildcardNucleiScans, setWildcardNucleiScans] = useState([]);
  const [mostRecentWildcardNucleiScan, setMostRecentWildcardNucleiScan] = useState(null);
  const [mostRecentWildcardNucleiScanStatus, setMostRecentWildcardNucleiScanStatus] = useState(null);
  const [isWildcardNucleiScanning, setIsWildcardNucleiScanning] = useState(false);
  const [wildcardNucleiConfig, setWildcardNucleiConfig] = useState(null);
  const [showWildcardNucleiResultsModal, setShowWildcardNucleiResultsModal] = useState(false);
  const [showWildcardNucleiHistoryModal, setShowWildcardNucleiHistoryModal] = useState(false);
  const [activeWildcardNucleiScan, setActiveWildcardNucleiScan] = useState(null);

  // Which Wildcard workflow tool the generic configuration modal is showing, as {key, name}. ONE modal
  // for every tool in the workflow: it renders whatever GET /wildcard-tools describes, so there is no
  // per-tool screen here to fall out of step with the server's vocabulary or with the MCP tool that
  // reads and writes the same rows.
  const [wildcardConfigTool, setWildcardConfigTool] = useState(null);

  // Which COMPANY workflow tool the generic configuration modal is showing, as {key, name}. Same
  // design as the Wildcard one above and for the same reason: it renders whatever GET /company-tools
  // describes, so there is no per-tool screen here to fall out of step with the server's vocabulary
  // or with the MCP company tool that reads and writes the same rows.
  //
  // The three Company tools that already own a target picker (Amass Enum, DNSx, Katana) do NOT use
  // this modal: their settings are extra tabs inside the picker they already have, so an operator
  // never has to know that two screens configure one tool.
  const [companyConfigTool, setCompanyConfigTool] = useState(null);

  // The on-prem IP/port scanner's own modal, which is not this generic one because it also has to
  // show WHICH network ranges and addresses the next scan will actually reach.
  const [showIPPortScanConfigModal, setShowIPPortScanConfigModal] = useState(false);

  // Katana Company state variables
  const [katanaCompanyScans, setKatanaCompanyScans] = useState([]);
  const [mostRecentKatanaCompanyScanStatus, setMostRecentKatanaCompanyScanStatus] = useState(null);
  const [mostRecentKatanaCompanyScan, setMostRecentKatanaCompanyScan] = useState(null);
  const [isKatanaCompanyScanning, setIsKatanaCompanyScanning] = useState(false);
  const [showKatanaCompanyResultsModal, setShowKatanaCompanyResultsModal] = useState(false);
  const [showKatanaCompanyHistoryModal, setShowKatanaCompanyHistoryModal] = useState(false);
  const [showKatanaCompanyConfigModal, setShowKatanaCompanyConfigModal] = useState(false);
  const [showExploreAttackSurfaceModal, setShowExploreAttackSurfaceModal] = useState(false);
  const [showAttackSurfaceVisualizationModal, setShowAttackSurfaceVisualizationModal] = useState(false);
  const [showManageAttackSurfaceModal, setShowManageAttackSurfaceModal] = useState(false);
  const [katanaCompanyCloudAssets, setKatanaCompanyCloudAssets] = useState([]);
  
  const [katanaURLScans, setKatanaURLScans] = useState([]);
  const [mostRecentKatanaURLScanStatus, setMostRecentKatanaURLScanStatus] = useState(null);
  const [mostRecentKatanaURLScan, setMostRecentKatanaURLScan] = useState(null);
  const [isKatanaURLScanning, setIsKatanaURLScanning] = useState(false);
  
  const [linkFinderURLScans, setLinkFinderURLScans] = useState([]);
  const [mostRecentLinkFinderURLScanStatus, setMostRecentLinkFinderURLScanStatus] = useState(null);
  const [mostRecentLinkFinderURLScan, setMostRecentLinkFinderURLScan] = useState(null);
  const [isLinkFinderURLScanning, setIsLinkFinderURLScanning] = useState(false);
  
  const [waybackURLsScans, setWaybackURLsScans] = useState([]);
  const [mostRecentWaybackURLsScanStatus, setMostRecentWaybackURLsScanStatus] = useState(null);
  const [mostRecentWaybackURLsScan, setMostRecentWaybackURLsScan] = useState(null);
  const [isWaybackURLsScanning, setIsWaybackURLsScanning] = useState(false);
  
  const [gauURLScans, setGAUURLScans] = useState([]);
  const [mostRecentGAUURLScanStatus, setMostRecentGAUURLScanStatus] = useState(null);
  const [mostRecentGAUURLScan, setMostRecentGAUURLScan] = useState(null);
  const [isGAUURLScanning, setIsGAUURLScanning] = useState(false);
  
  const [goSpiderURLScans, setGoSpiderURLScans] = useState([]);
  const [mostRecentGoSpiderURLScanStatus, setMostRecentGoSpiderURLScanStatus] = useState(null);
  const [mostRecentGoSpiderURLScan, setMostRecentGoSpiderURLScan] = useState(null);
  const [isGoSpiderURLScanning, setIsGoSpiderURLScanning] = useState(false);
  
  const [ffufURLScans, setFFUFURLScans] = useState([]);
  const [mostRecentFFUFURLScanStatus, setMostRecentFFUFURLScanStatus] = useState(null);
  const [mostRecentFFUFURLScan, setMostRecentFFUFURLScan] = useState(null);
  const [isFFUFURLScanning, setIsFFUFURLScanning] = useState(false);

  const [wafProbeScans, setWAFProbeScans] = useState([]);
  const [mostRecentWAFProbeScanStatus, setMostRecentWAFProbeScanStatus] = useState(null);
  const [mostRecentWAFProbeScan, setMostRecentWAFProbeScan] = useState(null);
  const [isWAFProbeScanning, setIsWAFProbeScanning] = useState(false);

  const [arjunScans, setArjunScans] = useState([]);
  const [mostRecentArjunScanStatus, setMostRecentArjunScanStatus] = useState(null);
  const [mostRecentArjunScan, setMostRecentArjunScan] = useState(null);
  const [isArjunScanning, setIsArjunScanning] = useState(false);
  
  
  const [x8Scans, setX8Scans] = useState([]);
  const [mostRecentX8ScanStatus, setMostRecentX8ScanStatus] = useState(null);
  const [mostRecentX8Scan, setMostRecentX8Scan] = useState(null);
  const [isX8Scanning, setIsX8Scanning] = useState(false);
  
  const [crawlerResultsTool, setCrawlerResultsTool] = useState(null);
  const [showLinkFinderURLResultsModal, setShowLinkFinderURLResultsModal] = useState(false);
  const [showFFUFURLResultsModal, setShowFFUFURLResultsModal] = useState(false);
  const [showWAFProbeResultsModal, setShowWAFProbeResultsModal] = useState(false);
  const [showWAFProbeConfigModal, setShowWAFProbeConfigModal] = useState(false);
  // A refused run is not a failure to report to the console. The message names the budget that is
  // short and the value that would clear it, which is only useful on screen.
  const [wafProbeRunError, setWafProbeRunError] = useState('');
  // How many endpoints are currently SELECTED to be scanned, read from the saved config rather than
  // from any scan. It is the only one of the four card numbers that describes intent instead of
  // history, which is why it is not derived from wafProbeScans.
  const [wafProbeTargetCount, setWafProbeTargetCount] = useState(null);

  // A 1-second tick, running ONLY while an Amass scan is in flight.
  //
  // The card cannot use getLatestScanTime for a running scan: that reads execution_time, which the
  // server writes when the scan FINISHES. Mid-run it is empty, so the card would show "---" or, if
  // the row had not been replaced yet, the PREVIOUS scan's duration presented as the current one.
  // Elapsed time is derived from the running scan's created_at instead, and this tick is what makes
  // Which crawler's config modal is open, or null. One piece of state for all three, since only
  // one can be open at a time.
  const [crawlerConfigTool, setCrawlerConfigTool] = useState(null);
  // How many hosts each archive tool will actually query, versus how many it could. The default
  // host mode resolves at RUN time, so this is read from the server rather than derived from the
  // saved config: a config that says "default" does not itself know the number.
  const [archiveHostCounts, setArchiveHostCounts] = useState({
    waybackurls: null, gau: null, katana: null, gospider: null,
  });
  // Every discovery tool's cumulative distinct endpoint count, which is the same quantity
  // Consolidate ingests. Per-tool totals and the consolidated total now reconcile: the difference
  // between them is the overlap between tools plus the manual crawl, which is what consolidating is.
  const [toolEndpointCounts, setToolEndpointCounts] = useState({});

  // How much JavaScript LinkFinder will actually read, against how much has been discovered. The
  // two differ by default: the cap is 50 and truncation is silent, so without this the card cannot
  // distinguish a target with 50 bundles from one with 900.
  const [linkFinderJS, setLinkFinderJS] = useState(null);

  const [showArjunConfigModal, setShowArjunConfigModal] = useState(false);
  const [showArjunResultsModal, setShowArjunResultsModal] = useState(false);
  const [showX8ConfigModal, setShowX8ConfigModal] = useState(false);
  const [showX8ResultsModal, setShowX8ResultsModal] = useState(false);
  const [showApplicationQuestionsModal, setShowApplicationQuestionsModal] = useState(false);
  const [showMechanismsModal, setShowMechanismsModal] = useState(false);
  const [showNotableObjectsModal, setShowNotableObjectsModal] = useState(false);
  const [showSecurityControlsModal, setShowSecurityControlsModal] = useState(false);
  const [showThreatModelModal, setShowThreatModelModal] = useState(false);
  const [showFFUFConfigModal, setShowFFUFConfigModal] = useState(false);
  const [showFFUFSettingsModal, setShowFFUFSettingsModal] = useState(false);
  const [showManualCrawlResultsModal, setShowManualCrawlResultsModal] = useState(false);
  const [showExtensionInstallModal, setShowExtensionInstallModal] = useState(false);
  const [manualCrawlConnected, setManualCrawlConnected] = useState(false);
  const [manualCrawlLiveSession, setManualCrawlLiveSession] = useState(null);
  // Split the same way every other URL-workflow tool splits its results: direct is the scope
  // target's own host, adjacent is any other in-scope host (typically a separate API domain).
  // Previous liveness, so the card can refresh its counts the moment a recording stops rather
  // than sitting on stale numbers until the target is switched.
  const manualCrawlWasLiveRef = useRef(false);
  const manualCrawlRefreshTimeoutRef = useRef(null);
  const [manualCrawlDirectCount, setManualCrawlDirectCount] = useState(0);
  const [manualCrawlAdjacentCount, setManualCrawlAdjacentCount] = useState(0);
  // Distinct non-target hosts seen. This is the number that matters most for what to test next:
  // each one is a separate application surface the target talks to.
  const [manualCrawlAdjacentHostCount, setManualCrawlAdjacentHostCount] = useState(0);
  const [manualCrawlAuthHostCount, setManualCrawlAuthHostCount] = useState(0);
  const [showManageEndpointsModal, setShowManageEndpointsModal] = useState(false);
  const [consolidatedEndpointCount, setConsolidatedEndpointCount] = useState(0);
  const [isConsolidatingEndpoints, setIsConsolidatingEndpoints] = useState(false);
  // The latest validation scan, which drives the card's counts and the Investigate gate.
  const [endpointValidation, setEndpointValidation] = useState(null);
  // The combined run: Validate, then Investigate whatever Validate did not rule out. One record so
  // the card can show which phase is moving and the Results modal can show both from one run.
  const [endpointScanRun, setEndpointScanRun] = useState(null);
  const [isEndpointScanRunning, setIsEndpointScanRunning] = useState(false);
  const [showEndpointScanResultsModal, setShowEndpointScanResultsModal] = useState(false);
  // Surfaced on the card. A refusal to run is the most useful message this workflow produces and
  // it must not be swallowed into the console.
  const [endpointWorkflowError, setEndpointWorkflowError] = useState('');
  const [mechanismsForThreatModel, setMechanismsForThreatModel] = useState([]);
  const [notableObjectsForThreatModel, setNotableObjectsForThreatModel] = useState([]);
  const [securityControlsForThreatModel, setSecurityControlsForThreatModel] = useState([]);
  const [threatModelCounts, setThreatModelCounts] = useState({ questions: 0, mechanisms: 0, notableObjects: 0, securityControls: 0 });
  // The documented threats themselves, grouped by STRIDE category. Separate from the counts above,
  // which only measure the four supporting collections and say nothing about whether any threat has
  // actually been written.
  const [threatModelResults, setThreatModelResults] = useState({});
  // All four statuses on by default, so a fresh page applies no filtering at all. Each of the three
  // filters seeds from the stored copy and falls back to the unfiltered default when nothing is
  // stored, so a corrupt or partial stored object cannot start the operator on a view that hides rows.
  //
  // MIGRATION FROM THE OLD SWITCH. Builds before this one stored `hideRejected: true` when the
  // operator had chosen to hide rejections. Honouring it is the difference between returning to the
  // view you left and returning to one that has quietly re-added every settled row, so a stored true
  // with no stored status map seeds exactly one box off. Once the status map is written this branch
  // never fires again.
  const [threatStatusFilter, setThreatStatusFilter] = useState(() => {
    const base = storedChecks(THREAT_STATUS_FILTERS, STORED_THREAT_FILTERS.status);
    if (!STORED_THREAT_FILTERS.status && STORED_THREAT_FILTERS.hideRejected === true) {
      return { ...base, rejected: false };
    }
    return base;
  });
  // Every option on, so the default view is unfiltered. Stored as a key->bool map rather than a list
  // of enabled keys, because a map makes "explicitly off" distinguishable from "an option this build
  // has never heard of", and an unknown key then defaults to visible rather than hidden.
  const [threatSeverityFilter, setThreatSeverityFilter] = useState(
    () => storedChecks(THREAT_SEVERITY_FILTERS, STORED_THREAT_FILTERS.severity));
  const [threatAuthFilter, setThreatAuthFilter] = useState(
    () => storedChecks(THREAT_AUTH_FILTERS, STORED_THREAT_FILTERS.auth));
  // The glow on a validated threat is deliberate signal, not decoration, so it defaults ON. It is
  // also motion on a page an operator may sit in front of for an hour, which is why it can be turned
  // off without giving up the green outline that carries the same meaning.
  //
  // Seeded with `!== false` rather than truthiness: an absent key must mean ON. Plain truthiness
  // would make a first load, where nothing is stored, come up with the animation off.
  const [threatShowAnimation, setThreatShowAnimation] = useState(
    () => STORED_THREAT_FILTERS.showAnimation !== false);
  // How many threats carry each status, across every category. The old switch put this on its label
  // ("Hide rejected (101)") and that was the best thing about it: a filter whose effect is invisible
  // until you use it gets used blind. Counted over the unfiltered model on purpose, so the number
  // answers "how much of this section is settled" rather than "how much of my current view is".
  const threatStatusCounts = useMemo(() => {
    const counts = {};
    Object.values(threatModelResults || {}).forEach((list) => {
      (list || []).forEach((t) => {
        const k = threatStatusKey(t);
        counts[k] = (counts[k] || 0) + 1;
      });
    });
    return counts;
  }, [threatModelResults]);
  // Write back on every change rather than on unmount, because the browser refresh this exists to
  // survive never runs an unmount handler.
  useEffect(() => {
    try {
      localStorage.setItem(THREAT_FILTER_STORAGE_KEY, JSON.stringify({
        // `hideRejected` is deliberately no longer written. It is still READ once, by the
        // migration above, and a build that kept writing it would fight its own migration.
        status: threatStatusFilter,
        showAnimation: threatShowAnimation,
        severity: threatSeverityFilter,
        auth: threatAuthFilter,
      }));
    } catch (error) {
      // Storage unavailable or full. The filters still work for this page; they just will not
      // outlive it, which is the behaviour that existed before this was persisted at all.
    }
  }, [threatStatusFilter, threatSeverityFilter, threatAuthFilter, threatShowAnimation]);
  // Which request flow demonstrates which threat.
  //
  // BOTH LISTS ARE FETCHED ONCE FOR THE WHOLE SECTION and grouped in the client. There are 33
  // threats across 6 categories on a real target; a fetch per threat is 33 requests to draw one
  // page, and a flow list per threat is 33 more.
  const [threatFlowLinks, setThreatFlowLinks] = useState([]);
  const [threatFlowLinksError, setThreatFlowLinksError] = useState('');
  const [threatFlowChoices, setThreatFlowChoices] = useState([]);
  const [threatFlowChoicesTotal, setThreatFlowChoicesTotal] = useState(0);
  const [threatFlowChoicesError, setThreatFlowChoicesError] = useState('');
  const [threatFlowChoicesLoading, setThreatFlowChoicesLoading] = useState(false);
  // Which threat is mid-write, and the last write failure, kept per threat so a failure reports
  // against the row that was clicked rather than as a banner over rows that are fine.
  const [threatFlowBusyId, setThreatFlowBusyId] = useState('');
  const [threatFlowActionError, setThreatFlowActionError] = useState(null);
  // Ad hoc notes on ONE threat: what the operator worked out while reading and testing it.
  //
  // KEYED BY THREAT ID AND FETCHED LAZILY, unlike the flow links above which come back in one request
  // for the whole section. The list route is keyed by threat_id and there is no bulk form of it, so
  // "load them with the threats" means one request per threat - 193 of them on the live target, to
  // draw a block that is collapsed by default and that most threats will never have a note on. The
  // notes block's own disclosure toggle is what triggers the read; the accordion cannot be, because
  // it is alwaysOpen and uncontrolled and offers no per-item expand hook.
  //
  // LOADED IS TRACKED SEPARATELY FROM THE LIST because "not fetched yet", "fetched and empty" and
  // "the read failed" are three different sentences and an empty array can only say one of them. A
  // failed read that rendered as "no notes" would be a claim about the server this screen is in no
  // position to make - the same rule the flow links follow with linksError.
  const [threatNotesByThreat, setThreatNotesByThreat] = useState({});
  const [threatNotesLoaded, setThreatNotesLoaded] = useState({});
  const [threatNotesLoading, setThreatNotesLoading] = useState({});
  const [threatNotesError, setThreatNotesError] = useState({});
  // Which threat is mid-write and the last write failure, kept per threat for the same reason the
  // flow links do it: a failure reports against the row that was clicked, not as a banner over rows
  // that are fine.
  const [threatNotesBusyId, setThreatNotesBusyId] = useState('');
  const [threatNotesActionError, setThreatNotesActionError] = useState(null);
  const [showClientIdentityPatternsModal, setShowClientIdentityPatternsModal] = useState(false);
  const [showPossibleAttacksModal, setShowPossibleAttacksModal] = useState(false);
  const [possibleAttacksCategory, setPossibleAttacksCategory] = useState(null);
  const [headerCookieCounts, setHeaderCookieCounts] = useState({ hidden_headers: 0, hidden_cookies: 0, client_side: 0, server_side: 0 });
  const [authzCounts, setAuthzCounts] = useState(
    { patterns: 0, parameter: 0, rules: 0, forbidden: 0 });
  const [showPolicyAccessModal, setShowPolicyAccessModal] = useState(false);
  const [showRoleAccessModal, setShowRoleAccessModal] = useState(false);
  const [showDiscretionaryAccessModal, setShowDiscretionaryAccessModal] = useState(false);
  const [authFlowCounts, setAuthFlowCounts] = useState(
    { register: 0, login: 0, mfa_otp: 0, magic_link: 0, reset: 0, total: 0, recorded: 0 });
  // Session tokens the operator has saved, and how many are switched on. Active is the number that
  // decides whether every other scan runs authenticated or against a login wall.
  const [sessionTokenCounts, setSessionTokenCounts] = useState({ total: 0, active: 0, expired: 0 });
  const [showRecordAuthFlowsModal, setShowRecordAuthFlowsModal] = useState(false);
  const [showManualAuthFlowModal, setShowManualAuthFlowModal] = useState(false);
  const [showManageSessionsModal, setShowManageSessionsModal] = useState(false);
  const [showRefreshSessionModal, setShowRefreshSessionModal] = useState(false);
  const [showSessionInvestigateModal, setShowSessionInvestigateModal] = useState(false);
  // How long this application's session lasts, as measured by the token characterisation engine.
  // It starts as the word UNKNOWN rather than as a blank or a zero, because a tile reading "0" or
  // "-" is read as "no expiry", which is the opposite of an unmeasured lifetime.
  const [sessionTtl, setSessionTtl] = useState(() => summariseSessionTtl(null));

  const handleCloseAmassResults = () => setAmassResultsTab(null);
  const handleCloseUniqueSubdomainsModal = () => setShowUniqueSubdomainsModal(false);
  const handleCloseMetaDataModal = () => setShowMetaDataModal(false);
  
  const handleOpenConfigureMetaDataModal = () => {
    // G1.7: target-urls are loaded by configureMetaDataQuery (enabled on open), not fetched here.
    setShowConfigureMetaDataModal(true);
  };
  
  const handleCloseConfigureMetaDataModal = () => setShowConfigureMetaDataModal(false);
  
  const handleSaveMetaDataConfig = (config) => {
    if (!activeTarget) return;
    setMetaDataScanConfigs(prev => ({
      ...prev,
      [activeTarget.id]: config
    }));
  };
  
  const handleCloseSettingsModal = () => {
    setShowSettingsModal(false);
    const checkApiKeys = async () => {
      try {
        const response = await fetch(
          `/api/api/api-keys`
        );
        if (!response.ok) {
          throw new Error('Failed to fetch API keys');
        }
        const data = await response.json();
        
        // Check SecurityTrails API key based on localStorage selection
        const selectedSecurityTrailsKey = localStorage.getItem('selectedApiKey_SecurityTrails');
        const hasSecurityTrailsKey = selectedSecurityTrailsKey && 
          Array.isArray(data) && 
          data.some(key => 
            key.tool_name === 'SecurityTrails' && 
            key.api_key_name === selectedSecurityTrailsKey &&
            key.key_values?.api_key?.trim() !== ''
          );
        setHasSecurityTrailsApiKey(hasSecurityTrailsKey);
        
        // Check GitHub API key based on localStorage selection
        const selectedGitHubKey = localStorage.getItem('selectedApiKey_GitHub');
        const hasGitHubKey = selectedGitHubKey && 
          Array.isArray(data) && 
          data.some(key => 
            key.tool_name === 'GitHub' && 
            key.api_key_name === selectedGitHubKey &&
            key.key_values?.api_key?.trim() !== ''
          );
        setHasGitHubApiKey(hasGitHubKey);
        
        // Check Censys API key based on localStorage selection
        const selectedCensysKey = localStorage.getItem('selectedApiKey_Censys');
        const hasCensysKey = selectedCensysKey && 
          Array.isArray(data) && 
          data.some(key => 
            key.tool_name === 'Censys' && 
            key.api_key_name === selectedCensysKey &&
            key.key_values?.app_id?.trim() !== '' && 
            key.key_values?.app_secret?.trim() !== ''
          );
        setHasCensysApiKey(hasCensysKey);
        
        // Check Shodan API key based on localStorage selection
        const selectedShodanKey = localStorage.getItem('selectedApiKey_Shodan');
        const hasShodanKey = selectedShodanKey && 
          Array.isArray(data) && 
          data.some(key => 
            key.tool_name === 'Shodan' && 
            key.api_key_name === selectedShodanKey &&
            key.key_values?.api_key?.trim() !== ''
          );
        setHasShodanApiKey(hasShodanKey);
      } catch (error) {
        console.error('[API-KEYS] Error checking API keys:', error);
        setHasSecurityTrailsApiKey(false);
        setHasGitHubApiKey(false);
        setHasCensysApiKey(false);
        setHasShodanApiKey(false);
      }
    };
    checkApiKeys();
  };
  const handleCloseExportModal = () => {
    setShowExportModal(false);
    setExportInitialSelectedIds(null);
  };
  const handleCloseSecurityTrailsCompanyResultsModal = () => setShowSecurityTrailsCompanyResultsModal(false);
  const handleOpenSecurityTrailsCompanyResultsModal = () => setShowSecurityTrailsCompanyResultsModal(true);
  // Add handler for history modal
  const handleCloseSecurityTrailsCompanyHistoryModal = () => setShowSecurityTrailsCompanyHistoryModal(false);
  const handleOpenSecurityTrailsCompanyHistoryModal = () => setShowSecurityTrailsCompanyHistoryModal(true);
  const handleCloseCensysCompanyResultsModal = () => setShowCensysCompanyResultsModal(false);
  const handleOpenCensysCompanyResultsModal = () => setShowCensysCompanyResultsModal(true);
  const handleCloseCensysCompanyHistoryModal = () => setShowCensysCompanyHistoryModal(false);
  const handleOpenCensysCompanyHistoryModal = () => setShowCensysCompanyHistoryModal(true);
  const handleCloseGitHubReconResultsModal = () => setShowGitHubReconResultsModal(false);
  const handleOpenGitHubReconResultsModal = () => setShowGitHubReconResultsModal(true);
  const handleCloseGitHubReconHistoryModal = () => setShowGitHubReconHistoryModal(false);
  const handleOpenGitHubReconHistoryModal = () => setShowGitHubReconHistoryModal(true);
  const handleCloseShodanCompanyResultsModal = () => setShowShodanCompanyResultsModal(false);
  const handleOpenShodanCompanyResultsModal = () => setShowShodanCompanyResultsModal(true);

  const handleCloseShodanCompanyHistoryModal = () => setShowShodanCompanyHistoryModal(false);
  const handleOpenShodanCompanyHistoryModal = () => setShowShodanCompanyHistoryModal(true);

  const handleCloseAddWildcardTargetsModal = () => setShowAddWildcardTargetsModal(false);
  const handleOpenAddWildcardTargetsModal = () => setShowAddWildcardTargetsModal(true);

  const handleCloseTrimRecordsModal = () => setTrimKind(null);
  const handleOpenTrimRootDomainsModal = () => setTrimKind('root_domains');
  const handleOpenTrimNetworkRangesModal = () => setTrimKind('network_ranges');

  const handleCloseLiveWebServersResultsModal = () => setShowLiveWebServersResultsModal(false);
  const handleOpenLiveWebServersResultsModal = () => setShowLiveWebServersResultsModal(true);

  const handleCloseAmassEnumConfigModal = () => setShowAmassEnumConfigModal(false);
  const handleOpenAmassEnumConfigModal = () => setShowAmassEnumConfigModal(true);

  const handleCloseAmassEnumCompanyResultsModal = () => setShowAmassEnumCompanyResultsModal(false);
  const handleOpenAmassEnumCompanyResultsModal = () => setShowAmassEnumCompanyResultsModal(true);
  
  const handleCloseAmassEnumCompanyHistoryModal = () => setShowAmassEnumCompanyHistoryModal(false);
  const handleOpenAmassEnumCompanyHistoryModal = () => setShowAmassEnumCompanyHistoryModal(true);

  const handleAmassEnumConfigSave = async (config) => {
    if (activeTargetRef.current?.id !== activeTarget?.id) return;
    if (config && config.domains) {
      setAmassEnumSelectedDomainsCount(config.domains.length);
    }
    // Reload the complete config to recalculate wildcard domains count
    loadAmassEnumConfig();
  };

  const loadAmassEnumConfig = async () => {
    if (!activeTarget?.id) return;

    try {
      const response = await targetFetch(
        `/api/amass-enum-config/${activeTarget.id}`
      );
      
      if (response.ok) {
        const config = await response.json();
        if (config.domains && Array.isArray(config.domains)) {
          setAmassEnumSelectedDomainsCount(config.domains.length);
        } else {
          setAmassEnumSelectedDomainsCount(0);
        }
        
        // Always calculate wildcard domains count from discovered domains
        if (config.wildcard_domains && Array.isArray(config.wildcard_domains) && config.wildcard_domains.length > 0) {
          try {
            // Fetch all scope targets to find wildcard targets
            const scopeTargetsResponse = await targetFetch(
              `/api/scopetarget/read`
            );
            
            if (scopeTargetsResponse.ok) {
              const scopeTargetsData = await scopeTargetsResponse.json();
              const targets = Array.isArray(scopeTargetsData) ? scopeTargetsData : scopeTargetsData.targets;
              
              if (targets && Array.isArray(targets)) {
                let totalDiscoveredDomains = 0;
                
                // Find wildcard targets that match our saved wildcard domains
                const wildcardTargets = targets.filter(target => {
                  if (!target || target.type !== 'Wildcard') return false;
                  
                  const rootDomainFromWildcard = target.scope_target.startsWith('*.') 
                    ? target.scope_target.substring(2) 
                    : target.scope_target;
                  
                  return config.wildcard_domains.includes(rootDomainFromWildcard);
                });
                
                // Count discovered domains from each wildcard target
                for (const wildcardTarget of wildcardTargets) {
                  try {
                    const liveWebServersResponse = await targetFetch(
                      `/api/api/scope-targets/${wildcardTarget.id}/target-urls`
                    );
                    
                    if (liveWebServersResponse.ok) {
                      const liveWebServersData = await liveWebServersResponse.json();
                      const targetUrls = Array.isArray(liveWebServersData) ? liveWebServersData : liveWebServersData.target_urls;
                      
                      if (targetUrls && Array.isArray(targetUrls)) {
                        const discoveredDomains = Array.from(new Set(
                          targetUrls
                            .map(url => {
                              try {
                                if (!url || !url.url) return null;
                                const urlObj = new URL(url.url);
                                return urlObj.hostname;
                              } catch {
                                return null;
                              }
                            })
                            .filter(domain => domain && domain !== wildcardTarget.scope_target)
                        ));
                        
                        totalDiscoveredDomains += discoveredDomains.length;
                      }
                    }
                  } catch (error) {
                    console.error(`Error fetching wildcard domains for ${wildcardTarget.scope_target}:`, error);
                  }
                }
                
                setAmassEnumWildcardDomainsCount(totalDiscoveredDomains);
              } else {
                setAmassEnumWildcardDomainsCount(0);
              }
            } else {
              setAmassEnumWildcardDomainsCount(0);
            }
          } catch (error) {
            console.error('Error calculating wildcard domains count:', error);
            setAmassEnumWildcardDomainsCount(0);
          }
        } else {
          setAmassEnumWildcardDomainsCount(0);
        }
      } else {
        setAmassEnumSelectedDomainsCount(0);
        setAmassEnumWildcardDomainsCount(0);
      }
    } catch (error) {
      console.error('Error loading Amass Enum config:', error);
      setAmassEnumSelectedDomainsCount(0);
      setAmassEnumWildcardDomainsCount(0);
    }
  };

  // Update scanned domains count and cloud domains when scan status changes
  useEffect(() => {
    const updateScanResults = async () => {
      if (activeTarget && mostRecentAmassEnumCompanyScan && mostRecentAmassEnumCompanyScan.scan_id && !isAmassEnumCompanyScanning && mostRecentAmassEnumCompanyScanStatus === 'success') {
        try {
          // Fetch raw results count
          const rawResultsResponse = await targetFetch(
            `/api/amass-enum-company/${mostRecentAmassEnumCompanyScan.scan_id}/raw-results`
          );
          if (rawResultsResponse.ok) {
            const rawResults = await rawResultsResponse.json();
            // Count unique domains from raw results, not total number of results
            const uniqueDomains = rawResults ? [...new Set(rawResults.map(result => result.domain))].length : 0;
            setAmassEnumScannedDomainsCount(uniqueDomains);
          }

          // Fetch cloud domains count
          const cloudDomainsResponse = await targetFetch(
            `/api/amass-enum-company/${mostRecentAmassEnumCompanyScan.scan_id}/cloud-domains`
          );
          if (cloudDomainsResponse.ok) {
            const cloudDomains = await cloudDomainsResponse.json();
            setAmassEnumCompanyCloudDomains(cloudDomains || []);
          }
        } catch (error) {
          console.error('Error updating scan results:', error);
        }
      }
    };
    
    updateScanResults();
  }, [mostRecentAmassEnumCompanyScan, mostRecentAmassEnumCompanyScanStatus, isAmassEnumCompanyScanning]); // Removed activeTarget to prevent race condition

  // Update DNSx scan results when scan status changes
  useEffect(() => {
    const updateDNSxScanResults = async () => {
      if (activeTarget && mostRecentDNSxCompanyScan && mostRecentDNSxCompanyScan.scan_id && mostRecentDNSxCompanyScanStatus === 'success') {
        try {
          // Get the actual number of root domains that were scanned from the scan configuration
          // instead of counting discovered DNS records from raw results
          if (mostRecentDNSxCompanyScan.domains && Array.isArray(mostRecentDNSxCompanyScan.domains)) {
            setDnsxScannedDomainsCount(mostRecentDNSxCompanyScan.domains.length);
          } else {
            setDnsxScannedDomainsCount(0);
          }

          // Fetch DNS records count
          const dnsRecordsResponse = await targetFetch(
            `/api/dnsx-company/${mostRecentDNSxCompanyScan.scan_id}/dns-records`
          );
          if (dnsRecordsResponse.ok) {
            const dnsRecords = await dnsRecordsResponse.json();
            setDnsxCompanyDnsRecords(dnsRecords || []);
          }
        } catch (error) {
          console.error('Error updating DNSx scan results:', error);
        }
      }
    };
    
    updateDNSxScanResults();
  }, [mostRecentDNSxCompanyScan, mostRecentDNSxCompanyScanStatus]); // Removed activeTarget to prevent race condition

  const loadAmassIntelConfig = async () => {
    if (!activeTarget?.id) return;

    try {
      const response = await targetFetch(
        `/api/amass-intel-config/${activeTarget.id}`
      );
      
      if (response.ok) {
        const config = await response.json();
        if (config.network_ranges && Array.isArray(config.network_ranges)) {
          setAmassIntelSelectedNetworkRangesCount(config.network_ranges.length);
        } else {
          setAmassIntelSelectedNetworkRangesCount(0);
        }
      } else {
        setAmassIntelSelectedNetworkRangesCount(0);
      }
    } catch (error) {
      console.error('Error loading Amass Intel config:', error);
      setAmassIntelSelectedNetworkRangesCount(0);
    }
  };


  const handleConsolidateNetworkRanges = async () => {
    if (!activeTarget) return;
    
    setIsConsolidatingNetworkRanges(true);
    try {
      const result = await consolidateNetworkRanges(activeTarget);
      if (result) {
        await fetchConsolidatedNetworkRanges(activeTarget, setConsolidatedNetworkRanges, setConsolidatedNetworkRangesCount);
      }
    } catch (error) {
      console.error('Error during network range consolidation:', error);
    } finally {
      setIsConsolidatingNetworkRanges(false);
    }
  };

  // A run found on load keeps being polled, unless the user has moved to another target meanwhile.
  const isLiveScanOf = (target, scan) =>
    isLiveStatus(scan?.status, { pendingMeans: 'running' }) && activeTargetRef.current?.id === target.id;

  const watchIPPortScan = (scanId) => {
    setIsIPPortScanning(true);
    monitorIPPortScanStatus(
      scanId,
      (statusData) => {
        // The whole row, not only its status: Cancel needs the scan_id of the live run.
        setMostRecentIPPortScan(statusData);
        setMostRecentIPPortScanStatus(statusData.status);
        console.log('IP/Port scan status update:', statusData);
      },
      (completedData) => {
        console.log('IP/Port scan completed:', completedData);
        setIsIPPortScanning(false);
        // Refresh IP/Port scans list
        fetchIPPortScans(activeTarget, setIPPortScans, setMostRecentIPPortScan, setMostRecentIPPortScanStatus);
      },
      (error) => {
        console.error('IP/Port scan error:', error);
        setIsIPPortScanning(false);
      }
    );
  };

  const handleDiscoverLiveIPs = async () => {
    if (!activeTarget) {
      console.warn('No active target available for IP/Port scan');
      return;
    }

    try {
      setIsIPPortScanning(true);
      const response = await initiateIPPortScan(activeTarget.id);
      console.log('IP/Port scan initiated:', response);

      // Start monitoring the scan status
      if (response.scan_id) {
        watchIPPortScan(response.scan_id);
      }
    } catch (error) {
      notifyScanError('ip-port', error);
      console.error('Error initiating IP/Port scan:', error);
      setIsIPPortScanning(false);
      return false;
    }
  };

  const handlePortScanning = async () => {
    if (!activeTarget || !mostRecentIPPortScan || !mostRecentIPPortScan.scan_id) {
      console.error('Cannot initiate Company metadata scan: missing activeTarget or IP/Port scan');
      return;
    }

    console.log('Initiating Company metadata scan for IP/Port scan:', mostRecentIPPortScan.scan_id);
    
    try {
      setIsCompanyMetaDataScanning(true);
      
      const result = await initiateCompanyMetaDataScan(
        activeTarget,
        mostRecentIPPortScan.scan_id,
        monitorCompanyMetaDataScanStatus,
        setIsCompanyMetaDataScanning,
        setCompanyMetaDataScans,
        setMostRecentCompanyMetaDataScanStatus,
        setMostRecentCompanyMetaDataScan
      );
      
      if (result && result.success) {
        console.log('Company metadata scan initiated successfully');
      } else {
        console.error('Failed to initiate Company metadata scan');
        setIsCompanyMetaDataScanning(false);
        return false;
      }
    } catch (error) {
      console.error('Error initiating Company metadata scan:', error);
      setIsCompanyMetaDataScanning(false);
      return false;
    }
  };

  const handleLiveWebServersResults = () => {
    setShowLiveWebServersResultsModal(true);
  };

  const handleInvestigateRootDomains = () => {
    return initiateInvestigateScan(
      activeTarget,
      monitorInvestigateScanStatus,
      setIsInvestigateScanning,
      setInvestigateScans,
      setMostRecentInvestigateScanStatus,
      setMostRecentInvestigateScan
    );
  };

  const handleAddWildcardTarget = async (domain) => {
    try {
      const response = await fetch(`/api/scopetarget/add`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          type: 'Wildcard',
          mode: 'Passive',
          scope_target: domain,
          active: false,
        }),
      });

      if (!response.ok) {
        throw new Error('Failed to add wildcard target');
      }

      await fetchScopeTargets();
      setToastTitle('Success');
      setToastMessage(`Added ${domain} as Wildcard target successfully`);
      setShowToast(true);
      setTimeout(() => setShowToast(false), 3000);
    } catch (error) {
      console.error('Error adding wildcard target:', error);
      throw error;
    }
  };

  useEffect(() => {
    fetchScopeTargets({ keepOpen: true });
  }, [isScanning]);

  useEffect(() => {
    if (activeTarget && amassScans.length > 0) {
      setScanHistory(amassScans);
    }
  }, [activeTarget, amassScans, isScanning]);

  // Load Amass Enum config when component mounts and activeTarget becomes available
  useEffect(() => {
    if (activeTarget) {
      loadAmassEnumConfig();
    }
  }, [activeTarget?.id]); // Run when activeTarget.id changes (including initial load)

  // Load Amass Intel config when component mounts and activeTarget becomes available
  useEffect(() => {
    if (activeTarget) {
      loadAmassIntelConfig();
    }
  }, [activeTarget?.id]); // Run when activeTarget.id changes (including initial load)

  // Load DNSx config when component mounts and activeTarget becomes available
  useEffect(() => {
    if (activeTarget) {
      loadDNSxConfig();
    }
  }, [activeTarget?.id]); // Run when activeTarget.id changes (including initial load)

  // Load consolidated endpoint count when activeTarget changes
  useEffect(() => {
    if (activeTarget) {
      loadConsolidatedEndpointCount();
    } else {
      setConsolidatedEndpointCount(0);
    }
  }, [activeTarget?.id]);

  useEffect(() => {
    if (activeTarget) {
      fetchAmassScans(activeTarget, setAmassScans, setMostRecentAmassScan, setMostRecentAmassScanStatus, setDnsRecords, setSubdomains, setCloudDomains);
              fetchAmassIntelScans(activeTarget, setAmassIntelScans, setMostRecentAmassIntelScan, setMostRecentAmassIntelScanStatus, setAmassIntelNetworkRanges);
      fetchMetabigorCompanyScans(activeTarget, setMetabigorCompanyScans, setMostRecentMetabigorCompanyScan, setMostRecentMetabigorCompanyScanStatus, setMetabigorNetworkRanges);
      fetchHttpxScans(activeTarget, setHttpxScans, setMostRecentHttpxScan, setMostRecentHttpxScanStatus);
      fetchConsolidatedSubdomains(activeTarget, setConsolidatedSubdomains, setConsolidatedCount);
      fetchConsolidatedCompanyDomains(activeTarget, setConsolidatedCompanyDomains, setConsolidatedCompanyDomainsCount);
      fetchConsolidatedNetworkRanges(activeTarget, setConsolidatedNetworkRanges, setConsolidatedNetworkRangesCount);
      fetchAttackSurfaceAssetCounts(activeTarget, setAttackSurfaceASNsCount, setAttackSurfaceNetworkRangesCount, setAttackSurfaceIPAddressesCount, setAttackSurfaceLiveWebServersCount, setAttackSurfaceCloudAssetsCount, setAttackSurfaceFQDNsCount);
      // G1.8: AmassEnum/Intel/DNSx config already load via their own dedicated
      // [activeTarget?.id] effects above; the duplicate calls here were removed (storm cut).
      fetchGoogleDorkingDomains();
      fetchReverseWhoisDomains();
      fetchIPPortScans(activeTarget, setIPPortScans, setMostRecentIPPortScan, setMostRecentIPPortScanStatus).then((scan) => {
        if (isLiveScanOf(activeTarget, scan)) watchIPPortScan(scan.scan_id);
      });
      fetchNucleiScans(activeTarget, setNucleiScans, setMostRecentNucleiScan, setMostRecentNucleiScanStatus, setActiveNucleiScan, setIsNucleiScanning);
      if (activeTarget.type === 'Wildcard') {
        fetchNucleiScans(activeTarget, setWildcardNucleiScans, setMostRecentWildcardNucleiScan, setMostRecentWildcardNucleiScanStatus, setActiveWildcardNucleiScan, setIsWildcardNucleiScanning);
      }
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorScanStatus(
        activeTarget,
        setAmassScans,
        setMostRecentAmassScan,
        setIsScanning,
        setMostRecentAmassScanStatus,
        setDnsRecords,
        setSubdomains,
        setCloudDomains
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorAmassIntelScanStatus(
        activeTarget,
        setAmassIntelScans,
        setMostRecentAmassIntelScan,
        setIsAmassIntelScanning,
        setMostRecentAmassIntelScanStatus,
        setAmassIntelNetworkRanges
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorMetabigorCompanyScanStatus(
        activeTarget,
        setMetabigorCompanyScans,
        setMostRecentMetabigorCompanyScan,
        setIsMetabigorCompanyScanning,
        setMostRecentMetabigorCompanyScanStatus,
        setMetabigorNetworkRanges
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorHttpxScanStatus(
        activeTarget,
        setHttpxScans,
        setMostRecentHttpxScan,
        setIsHttpxScanning,
        setMostRecentHttpxScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorGauScanStatus(
        activeTarget,
        setGauScans,
        setMostRecentGauScan,
        setIsGauScanning,
        setMostRecentGauScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorSublist3rScanStatus(
        activeTarget,
        setSublist3rScans,
        setMostRecentSublist3rScan,
        setIsSublist3rScanning,
        setMostRecentSublist3rScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorAssetfinderScanStatus(
        activeTarget,
        setAssetfinderScans,
        setMostRecentAssetfinderScan,
        setIsAssetfinderScanning,
        setMostRecentAssetfinderScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorCTLScanStatus(
        activeTarget,
        setCTLScans,
        setMostRecentCTLScan,
        setIsCTLScanning,
        setMostRecentCTLScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorSubfinderScanStatus(
        activeTarget,
        setSubfinderScans,
        setMostRecentSubfinderScan,
        setIsSubfinderScanning,
        setMostRecentSubfinderScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget && activeTarget.type === 'URL') {
      monitorArjunScanStatus(
        activeTarget,
        setArjunScans,
        setMostRecentArjunScan,
        setIsArjunScanning,
        setMostRecentArjunScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget && activeTarget.type === 'URL') {
      monitorX8ScanStatus(
        activeTarget,
        setX8Scans,
        setMostRecentX8Scan,
        setIsX8Scanning,
        setMostRecentX8ScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorShuffleDNSScanStatus(
        activeTarget,
        setShuffleDNSScans,
        setMostRecentShuffleDNSScan,
        setIsShuffleDNSScanning,
        setMostRecentShuffleDNSScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorCeWLScanStatus(
        activeTarget,
        setCeWLScans,
        setMostRecentCeWLScan,
        setIsCeWLScanning,
        setMostRecentCeWLScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      const fetchCustomShuffleDNSScans = async () => {
        try {
          const response = await targetFetch(
            `/api/api/scope-targets/${activeTarget.id}/shufflednscustom-scans`
          );
          if (!response.ok) {
            throw new Error('Failed to fetch custom ShuffleDNS scans');
          }
          const scans = await response.json();
          if (scans && scans.length > 0) {
            const mostRecentScan = scans[0]; // Scans are ordered by created_at DESC
            setMostRecentShuffleDNSCustomScan(mostRecentScan);
            setMostRecentShuffleDNSCustomScanStatus(mostRecentScan.status);
            
            // If scan is complete and we were previously scanning, stop scanning
            if (isCeWLScanning && (mostRecentScan.status === 'success' || mostRecentScan.status === 'failed')) {
              setIsCeWLScanning(false);
            }
          }
        } catch (error) {
          console.error('Error fetching custom ShuffleDNS scans:', error);
        }
      };

      // Start polling if we're in the SHUFFLEDNS_CEWL step of auto scan OR if CeWL is scanning manually
      if ((isAutoScanning && autoScanCurrentStep === AUTO_SCAN_STEPS.SHUFFLEDNS_CEWL) || isCeWLScanning) {
        fetchCustomShuffleDNSScans();
        const interval = setInterval(fetchCustomShuffleDNSScans, 5000);
        return () => clearInterval(interval);
      } else {
        // If not in auto scan and not scanning, just fetch once
        fetchCustomShuffleDNSScans();
      }
    }
  }, [activeTarget, isAutoScanning, autoScanCurrentStep, isCeWLScanning]);

  // Add new useEffect for monitoring consolidated subdomains after scans complete
  useEffect(() => {
    if (activeTarget && (
      mostRecentAmassScanStatus === 'success' ||
      mostRecentSublist3rScanStatus === 'success' ||
      mostRecentAssetfinderScanStatus === 'success' ||
      mostRecentGauScanStatus === 'success' ||
      mostRecentCTLScanStatus === 'success' ||
      mostRecentSubfinderScanStatus === 'success' ||
      mostRecentShuffleDNSScanStatus === 'success' ||
      mostRecentShuffleDNSCustomScanStatus === 'success'
    )) {
      fetchConsolidatedSubdomains(activeTarget, setConsolidatedSubdomains, setConsolidatedCount);
      fetchConsolidatedCompanyDomains(activeTarget, setConsolidatedCompanyDomains, setConsolidatedCompanyDomainsCount);
    }
  }, [
    activeTarget,
    mostRecentAmassScanStatus,
    mostRecentSublist3rScanStatus,
    mostRecentAssetfinderScanStatus,
    mostRecentGauScanStatus,
    mostRecentCTLScanStatus,
    mostRecentSubfinderScanStatus,
    mostRecentShuffleDNSScanStatus,
    mostRecentShuffleDNSCustomScanStatus
  ]);

  // Add a useEffect to resume an in-progress Auto Scan after page refresh
  useEffect(() => {
    if (activeTarget && activeTarget.id) {
      // Fetch the current step from the API
      const fetchAndCheckAutoScanState = async () => {
        try {
          // First check if there's an active session for this target
          const sessionResponse = await fetch(
            `/api/api/auto-scan/sessions?target_id=${activeTarget.id}`
          );
          
          if (sessionResponse.ok) {
            const sessions = await sessionResponse.json();
            const runningSession = Array.isArray(sessions) && sessions.length > 0 
              ? sessions.find(s => s.status === 'running' || s.status === 'pending')
              : null;
              
            if (runningSession) {
              console.log(`Found in-progress Auto Scan session: ${runningSession.id}`);
              setAutoScanSessionId(runningSession.id);
            }
          }
          
          // Then check the current step
          const response = await fetch(
            `/api/api/auto-scan-state/${activeTarget.id}`
          );
          
          if (response.ok) {
            const data = await response.json();
            const currentStep = data.current_step;
            
            if (currentStep && currentStep !== AUTO_SCAN_STEPS.IDLE && currentStep !== AUTO_SCAN_STEPS.COMPLETED) {
              console.log(`Detected in-progress Auto Scan (step: ${currentStep}). Attempting to resume...`);
              setIsAutoScanning(true);
              resumeAutoScan(currentStep);
            }
          }
        } catch (error) {
          console.error('Error checking auto scan state:', error);
        }
      };
      
      fetchAndCheckAutoScanState();
    }
  }, []);

  const resumeAutoScan = async (fromStep) => {
        // Resume is gone with the loop: the server never stopped, so there is nothing to restart.
        // This path could not fire on a hard refresh anyway -- its effect has [] deps and reads an
        // activeTarget that is still null at mount.
  };

  // Open Modal Handlers

  const handleOpenScanHistoryModal = () => {
    setScanHistory(amassScans)
    setShowScanHistoryModal(true);
  };

  const handleOpenAmassResults = async (tab = 'subdomains') => {
    if (amassScans.length > 0) {
      const mostRecentScan = amassScans.reduce((latest, scan) => {
        const scanDate = new Date(scan.created_at);
        return scanDate > new Date(latest.created_at) ? scan : latest;
      }, amassScans[0]);

      const scanId = resultRun(mostRecentScan, amassScans)?.scan_id;
      if (scanId) {
        const [subRes, cloudRes, dnsRes] = await Promise.allSettled([
          targetFetch(`/api/amass/${scanId}/subdomain`).then((r) => (r.ok ? r.json() : Promise.reject(r.status))),
          targetFetch(`/api/amass/${scanId}/cloud`).then((r) => (r.ok ? r.json() : Promise.reject(r.status))),
          targetFetch(`/api/amass/${scanId}/dns`).then((r) => (r.ok ? r.json() : Promise.reject(r.status))),
        ]);

        if (subRes.status === 'fulfilled' && Array.isArray(subRes.value)) {
          setSubdomains(subRes.value);
        }
        if (cloudRes.status === 'fulfilled' && cloudRes.value) {
          const cloudData = cloudRes.value;
          const formattedCloudDomains = [];
          if (cloudData.aws_domains) {
            formattedCloudDomains.push(...cloudData.aws_domains.map((name) => ({ type: 'AWS', name })));
          }
          if (cloudData.azure_domains) {
            formattedCloudDomains.push(...cloudData.azure_domains.map((name) => ({ type: 'Azure', name })));
          }
          if (cloudData.gcp_domains) {
            formattedCloudDomains.push(...cloudData.gcp_domains.map((name) => ({ type: 'GCP', name })));
          }
          setCloudDomains(formattedCloudDomains);
        }
        if (dnsRes.status === 'fulfilled') {
          setDnsRecords(Array.isArray(dnsRes.value) ? dnsRes.value : []);
        }
      }
    }
    setAmassResultsTab(tab || 'subdomains');
  };

  const handleOpenSubdomainsModal = () => handleOpenAmassResults('subdomains');

  const handleClose = () => {
    setShowModal(false);
    setErrorMessage('');
  };

  const handleOpen = (options) => {
    // The type the dialog shows as selected when it opens.
    setSelections({ type: options?.practice === true ? 'URL' : 'Wildcard', inputText: '' });
    setPracticeOpen(options?.practice === true);
    setShowModal(true);
  };

  const handleSubmit = async () => {
    if (selections.type && selections.inputText) {
      const isValid = validateInput(selections.type, selections.inputText);
      if (!isValid.valid) {
        setErrorMessage(isValid.message);
        return;
      }

      try {
        const response = await fetch(`/api/scopetarget/add`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            type: selections.type,
            mode: 'Passive',
            scope_target: selections.inputText,
            active: false,
            visibility: selections.visibility || 'workspace',
            workflow_id: selections.workflowId || undefined,
          }),
        });

        if (!response.ok) {
          // A refused target comes back with the reason in plain text.
          const reason = response.status === 400 ? (await response.text().catch(() => '')).trim() : '';
          setErrorMessage(reason || 'Could not save the scope target. Try again.');
          return;
        }

        await fetchScopeTargets();
        handleClose();
        setSelections({
          type: 'Wildcard',
          inputText: '',
        });
      } catch (error) {
        console.error('Error:', error);
        setErrorMessage('Failed to save scope target');
      }
    } else {
      setErrorMessage('Please fill in all fields');
    }
  };

  const handleDelete = async (targetId = null) => {
    const idToDelete = targetId || activeTarget?.id;
    if (!idToDelete) return { ok: false, error: 'No scope target selected.' };

    try {
      const response = await fetch(`/api/scopetarget/delete/${idToDelete}`, {
        method: 'DELETE',
      });

      if (!response.ok) {
        let errMsg = `HTTP ${response.status}`;
        try {
          const errBody = await response.json();
          errMsg = errBody?.message || errBody?.error || errMsg;
        } catch {
          // keep status message
        }
        return { ok: false, error: errMsg };
      }

      // The refs, not the state: a bulk delete runs all its deletes from one render.
      const updatedTargets = scopeTargetsRef.current.filter((target) => target.id !== idToDelete);
      scopeTargetsRef.current = updatedTargets;
      setScopeTargets(updatedTargets);
      if (activeTargetRef.current?.id === idToDelete) {
        switchActiveTarget(updatedTargets[0] || null);
      }
      return { ok: true };
    } catch (error) {
      console.error('Error deleting scope target:', error);
      return { ok: false, error: error?.message || 'Failed to delete scope target.' };
    }
  };

  // keepOpen: only refresh the list. The server may not know yet which target was opened last.
  const fetchScopeTargets = async ({ keepOpen = false } = {}) => {
    setTargetsLoadError(false);
    const activeBefore = activeTargetRef.current?.id;
    try {
      const response = await fetch(`/api/scopetarget/read`);
      if (!response.ok) {
        throw new Error('Failed to fetch scope targets');
      }
      const data = await response.json();
      let list = Array.isArray(data) ? data : [];
      // A target the user opened while this list was loading stays open.
      const activeNow = activeTargetRef.current?.id;
      if ((keepOpen || activeNow !== activeBefore) && list.some((target) => target.id === activeNow)) {
        list = list.map((target) => ({ ...target, active: target.id === activeNow }));
      }
      setScopeTargets(list);
      setTargetsLoaded(true);

      if (list.length > 0) {
        const activeTargets = list.filter(target => target.active);

        if (activeTargets.length === 1) {
          switchActiveTarget(activeTargets[0]);
        } else {
          switchActiveTarget(list[0]);
          try {
            await fetch(`/api/scopetarget/${list[0].id}/activate`, {
              method: 'POST',
            });
          } catch (error) {
            console.error('Error setting active scope target:', error);
          }
        }
      } else {
        switchActiveTarget(null);
      }
    } catch (error) {
      console.error('Error fetching scope targets:', error);
      setTargetsLoadError(true);
      setTargetsLoaded(true);
    }
  };

  // Every state that belongs to one target. What is missing here shows, or sends, the last target's data.
  const resetTargetState = () => {
    leaveTarget();
    setIsScanning(false);
    setRunHistoryModal(null);
    setAmassScans([]);
    setAmassIntelScans([]);
    setDnsRecords([]);
    setSubdomains([]);
    setCloudDomains([]);
    setMostRecentAmassScan(null);
    setMostRecentAmassScanStatus(null);
    setMostRecentAmassIntelScan(null);
    setMostRecentAmassIntelScanStatus(null);
    setMostRecentMetabigorCompanyScan(null);
    setMostRecentMetabigorCompanyScanStatus(null);
    setAmassIntelNetworkRanges([]);
    setMetabigorNetworkRanges([]);
    setAmassEnumSelectedDomainsCount(0);
    setHttpxScans([]);
    setMostRecentHttpxScan(null);
    setMostRecentHttpxScanStatus(null);
    setGauScans([]);
    setMostRecentGauScan(null);
    setMostRecentGauScanStatus(null);
    setScanHistory([]);
    setConsolidatedCount(0);
    setNucleiScreenshotScans([]);
    setMostRecentNucleiScreenshotScan(null);
    setMostRecentNucleiScreenshotScanStatus(null);
    setMetaDataScans([]);
    setMostRecentMetaDataScan(null);
    setMostRecentMetaDataScanStatus(null);
    setCeWLScans([]);
    setMostRecentCeWLScan(null);
    setMostRecentCeWLScanStatus(null);
    setShuffleDNSScans([]);
    setMostRecentShuffleDNSScan(null);
    setMostRecentShuffleDNSScanStatus(null);
    setShuffleDNSCustomScans([]);
    setMostRecentShuffleDNSCustomScan(null);
    setMostRecentShuffleDNSCustomScanStatus(null);
    setNucleiScans([]);
    setMostRecentNucleiScan(null);
    setMostRecentNucleiScanStatus(null);
    setActiveNucleiScan(null);
    setWildcardNucleiScans([]);
    setMostRecentWildcardNucleiScan(null);
    setMostRecentWildcardNucleiScanStatus(null);
    setActiveWildcardNucleiScan(null);
    setAutoScanSessions([]);
    setAutoScanSessionId(null);
    setAutoScanCurrentStep(AUTO_SCAN_STEPS.IDLE);
    setIsAutoScanning(false);
    setIsAutoScanPaused(false);
    setIsAutoScanPausing(false);
    setIsAutoScanCancelling(false);
    setGoogleDorkingDomains([]);
    setGoogleDorkingError('');
    setReverseWhoisDomains([]);
    setReverseWhoisError('');
    setSecurityTrailsCompanyScans([]);
    setMostRecentSecurityTrailsCompanyScan(null);
    setMostRecentSecurityTrailsCompanyScanStatus(null);
    setCensysCompanyScans([]);
    setMostRecentCensysCompanyScan(null);
    setMostRecentCensysCompanyScanStatus(null);
    setShodanCompanyScans([]);
    setMostRecentShodanCompanyScan(null);
    setMostRecentShodanCompanyScanStatus(null);
    setGitHubReconScans([]);
    setMostRecentGitHubReconScan(null);
    setMostRecentGitHubReconScanStatus(null);
    setIsAmassIntelScanning(false);
    setIsHttpxScanning(false);
    setIsGauScanning(false);
    setSublist3rScans([]);
    setMostRecentSublist3rScanStatus(null);
    setMostRecentSublist3rScan(null);
    setIsSublist3rScanning(false);
    setAssetfinderScans([]);
    setMostRecentAssetfinderScanStatus(null);
    setMostRecentAssetfinderScan(null);
    setIsAssetfinderScanning(false);
    setCTLScans([]);
    setIsCTLScanning(false);
    setMostRecentCTLScan(null);
    setMostRecentCTLScanStatus(null);
    setSubfinderScans([]);
    setMostRecentSubfinderScanStatus(null);
    setMostRecentSubfinderScan(null);
    setIsSubfinderScanning(false);
    setIsShuffleDNSScanning(false);
    setIsCeWLScanning(false);
    setGoSpiderScans([]);
    setMostRecentGoSpiderScanStatus(null);
    setMostRecentGoSpiderScan(null);
    setIsGoSpiderScanning(false);
    setSubdomainizerScans([]);
    setMostRecentSubdomainizerScanStatus(null);
    setMostRecentSubdomainizerScan(null);
    setIsSubdomainizerScanning(false);
    setIsNucleiScreenshotScanning(false);
    setInvestigateScans([]);
    setMostRecentInvestigateScanStatus(null);
    setMostRecentInvestigateScan(null);
    setIsInvestigateScanning(false);
    setCTLCompanyScans([]);
    setMostRecentCTLCompanyScanStatus(null);
    setMostRecentCTLCompanyScan(null);
    setIsCTLCompanyScanning(false);
    setMetabigorCompanyScans([]);
    setIsMetabigorCompanyScanning(false);
    setGoogleDorkingScans([]);
    setMostRecentGoogleDorkingScanStatus(null);
    setMostRecentGoogleDorkingScan(null);
    setIsGoogleDorkingScanning(false);
    setIsSecurityTrailsCompanyScanning(false);
    setIsCensysCompanyScanning(false);
    setIsGitHubReconScanning(false);
    setIsShodanCompanyScanning(false);
    setAmassEnumCompanyScans([]);
    setMostRecentAmassEnumCompanyScan(null);
    setMostRecentAmassEnumCompanyScanStatus(null);
    setIsAmassEnumCompanyScanning(false);
    setIPPortScans([]);
    setMostRecentIPPortScan(null);
    setMostRecentIPPortScanStatus(null);
    setIsIPPortScanning(false);
    setIsMetaDataScanning(false);
    setCompanyMetaDataScans([]);
    setMostRecentCompanyMetaDataScanStatus(null);
    setMostRecentCompanyMetaDataScan(null);
    setIsCompanyMetaDataScanning(false);
    setDnsxCompanyScans([]);
    setMostRecentDNSxCompanyScan(null);
    setMostRecentDNSxCompanyScanStatus(null);
    setIsDNSxCompanyScanning(false);
    setCloudEnumScans([]);
    setMostRecentCloudEnumScanStatus(null);
    setMostRecentCloudEnumScan(null);
    setIsCloudEnumScanning(false);
    setIsNucleiScanning(false);
    setIsWildcardNucleiScanning(false);
    setKatanaCompanyScans([]);
    setMostRecentKatanaCompanyScanStatus(null);
    setMostRecentKatanaCompanyScan(null);
    setIsKatanaCompanyScanning(false);
    setKatanaURLScans([]);
    setMostRecentKatanaURLScanStatus(null);
    setMostRecentKatanaURLScan(null);
    setIsKatanaURLScanning(false);
    setLinkFinderURLScans([]);
    setMostRecentLinkFinderURLScanStatus(null);
    setMostRecentLinkFinderURLScan(null);
    setIsLinkFinderURLScanning(false);
    setWaybackURLsScans([]);
    setMostRecentWaybackURLsScanStatus(null);
    setMostRecentWaybackURLsScan(null);
    setIsWaybackURLsScanning(false);
    setGAUURLScans([]);
    setMostRecentGAUURLScanStatus(null);
    setMostRecentGAUURLScan(null);
    setIsGAUURLScanning(false);
    setGoSpiderURLScans([]);
    setMostRecentGoSpiderURLScanStatus(null);
    setMostRecentGoSpiderURLScan(null);
    setIsGoSpiderURLScanning(false);
    setFFUFURLScans([]);
    setMostRecentFFUFURLScanStatus(null);
    setMostRecentFFUFURLScan(null);
    setIsFFUFURLScanning(false);
    setWAFProbeScans([]);
    setMostRecentWAFProbeScanStatus(null);
    setMostRecentWAFProbeScan(null);
    setIsWAFProbeScanning(false);
    setArjunScans([]);
    setMostRecentArjunScanStatus(null);
    setMostRecentArjunScan(null);
    setIsArjunScanning(false);
    setX8Scans([]);
    setMostRecentX8ScanStatus(null);
    setMostRecentX8Scan(null);
    setIsX8Scanning(false);
    setConsolidatedSubdomains([]);
    setIsConsolidating(false);
    setConsolidatedCompanyDomains([]);
    setConsolidatedCompanyDomainsCount(0);
    setIsConsolidatingCompanyDomains(false);
    setConsolidatedNetworkRanges([]);
    setConsolidatedNetworkRangesCount(0);
    setIsConsolidatingNetworkRanges(false);
    setIsConsolidatingAttackSurface(false);
    setIsInvestigatingFQDNs(false);
    setConsolidatedAttackSurfaceResult(null);
    setAttackSurfaceASNsCount(0);
    setAttackSurfaceNetworkRangesCount(0);
    setAttackSurfaceIPAddressesCount(0);
    setAttackSurfaceLiveWebServersCount(0);
    setAttackSurfaceCloudAssetsCount(0);
    setAttackSurfaceFQDNsCount(0);
    setHttpxScanConfig(null);
    setNucleiConfig(null);
    setWildcardNucleiConfig(null);
    setTargetURLs([]);
    setSelectedTargetURL(null);
    setAmassEnumScannedDomainsCount(0);
    setAmassEnumWildcardDomainsCount(0);
    setAmassEnumCompanyCloudDomains([]);
    setAmassIntelSelectedNetworkRangesCount(0);
    setCompanyMetaDataResults([]);
    setDnsxSelectedDomainsCount(0);
    setDnsxScannedDomainsCount(0);
    setDnsxWildcardDomainsCount(0);
    setDnsxCompanyDnsRecords([]);
    setKatanaCompanyCloudAssets([]);
    setWafProbeRunError('');
    setWafProbeTargetCount(null);
    setArchiveHostCounts({ waybackurls: null, gau: null, katana: null, gospider: null });
    setToolEndpointCounts({});
    setLinkFinderJS(null);
    setManualCrawlConnected(false);
    setManualCrawlLiveSession(null);
    setManualCrawlDirectCount(0);
    setManualCrawlAdjacentCount(0);
    setManualCrawlAdjacentHostCount(0);
    setManualCrawlAuthHostCount(0);
    setConsolidatedEndpointCount(0);
    setIsConsolidatingEndpoints(false);
    setEndpointValidation(null);
    setEndpointScanRun(null);
    setIsEndpointScanRunning(false);
    setEndpointWorkflowError('');
    setMechanismsForThreatModel([]);
    setNotableObjectsForThreatModel([]);
    setSecurityControlsForThreatModel([]);
    setThreatModelCounts({ questions: 0, mechanisms: 0, notableObjects: 0, securityControls: 0 });
    setThreatModelResults({});
    setThreatFlowLinks([]);
    setThreatFlowLinksError('');
    setThreatFlowChoices([]);
    setThreatFlowChoicesTotal(0);
    setThreatFlowChoicesError('');
    setThreatFlowChoicesLoading(false);
    setThreatFlowBusyId('');
    setThreatFlowActionError(null);
    setAuthzCounts({ patterns: 0, parameter: 0, rules: 0, forbidden: 0 });
    setAuthFlowCounts({ register: 0, login: 0, mfa_otp: 0, magic_link: 0, reset: 0, total: 0, recorded: 0 });
    setSessionTokenCounts({ total: 0, active: 0, expired: 0 });
    setSessionTtl(summariseSessionTtl(null));
    setFfufFindingCount(null);
    setFfufNotableCount(null);
    setIsFFUFFlowRunning(false);
    setFfufRun(null);
    setFfufFlowSteps({ enabled: 0, total: 0 });
    setParamTargetCounts({ arjun: null, x8: null });
    setAttackVectorCounts({});
    setAttackVectorCoverage(null);
    setIsConsolidatingAttackVectors(false);
    setAttackVectorReflection(null);
    setAttackVectorReflectionError(null);
    setIsProbingReflection(false);
    setTriageRunStatus(null);
    setTriageRunError(null);
    setTriageAwaiting(false);
    setBuilderInitialFlowId(null);
    setRepeaterCaptureId(null);
    setRepeaterRawRequest(null);
    setFlowCardMetrics(null);
    setDetectRun(null);
    setDetectStarting(false);
    setVectorToolStatus({});
    endpointScanPollActiveRef.current = false;
    probeWasRunning.current = false;
    triageWasRunning.current = false;
    triageExpectedUntil.current = 0;
  };

  const switchActiveTarget = (target) => {
    if (activeTargetRef.current?.id !== target?.id) resetTargetState();
    activeTargetRef.current = target;
    setActiveTarget(target);
  };

  const handleActiveSelect = async (target) => {
    switchActiveTarget(target);
    
    // Update the backend to set this target as active
    try {
      const response = await fetch(
        `/api/scopetarget/${target.id}/activate`,
        {
          method: 'POST',
        }
      );
      if (!response.ok) {
        throw new Error('Failed to update active scope target');
      }
      if (activeTargetRef.current?.id !== target.id) return;
      // Update the local scope targets list to reflect the change
      setScopeTargets(prev => prev.map(t => ({
        ...t,
        active: t.id === target.id
      })));

      // Not awaited: Wildfire waits for this function, and these stop when the target changes again.
      loadTargetScans(target);
    } catch (error) {
      console.error('Error updating active scope target:', error);
    }
  };

  const loadTargetScans = async (target) => {
    try {
      if (target.id) {
        // Fetch screenshot scans
        const screenshotResponse = await targetFetch(
          `/api/scopetarget/${target.id}/scans/nuclei-screenshot`
        );
        if (screenshotResponse.ok) {
          const screenshotData = await screenshotResponse.json();
          setNucleiScreenshotScans(screenshotData);
          if (screenshotData && screenshotData.length > 0) {
            setMostRecentNucleiScreenshotScan(screenshotData[0]);
            setMostRecentNucleiScreenshotScanStatus(screenshotData[0].status);
          }
        }

        // Fetch metadata scans
        const metadataResponse = await targetFetch(
          `/api/scopetarget/${target.id}/scans/metadata`
        );
        if (metadataResponse.ok) {
          const metadataData = await metadataResponse.json();
          setMetaDataScans(metadataData);
          if (metadataData && metadataData.length > 0) {
            setMostRecentMetaDataScan(metadataData[0]);
            setMostRecentMetaDataScanStatus(metadataData[0].status);
          }
        }

        // Fetch CEWL scans
        const cewlResponse = await targetFetch(
          `/api/scopetarget/${target.id}/scans/cewl`
        );
        if (cewlResponse.ok) {
          const cewlData = await cewlResponse.json();
          setCeWLScans(cewlData);
          if (cewlData && cewlData.length > 0) {
            setMostRecentCeWLScan(cewlData[0]);
            setMostRecentCeWLScanStatus(cewlData[0].status);
          }
        }

        // Fetch ShuffleDNS scans
        const shufflednsResponse = await targetFetch(
          `/api/scopetarget/${target.id}/scans/shuffledns`
        );
        if (shufflednsResponse.ok) {
          const shufflednsData = await shufflednsResponse.json();
          setShuffleDNSScans(shufflednsData);
          if (shufflednsData && shufflednsData.length > 0) {
            setMostRecentShuffleDNSScan(shufflednsData[0]);
            setMostRecentShuffleDNSScanStatus(shufflednsData[0].status);
          }
        }

        // Fetch ShuffleDNS Custom scans
        const shufflednsCustomResponse = await targetFetch(
          `/api/api/scope-targets/${target.id}/shufflednscustom-scans`
        );
        if (shufflednsCustomResponse.ok) {
          const shufflednsCustomData = await shufflednsCustomResponse.json();
          setShuffleDNSCustomScans(shufflednsCustomData);
          if (shufflednsCustomData && shufflednsCustomData.length > 0) {
            setMostRecentShuffleDNSCustomScan(shufflednsCustomData[0]);
            setMostRecentShuffleDNSCustomScanStatus(shufflednsCustomData[0].status);
          }
        }

        // Fetch SecurityTrails Company scans
        const securitytrailsResponse = await targetFetch(
          `/api/scopetarget/${target.id}/scans/securitytrails-company`
        );
        if (securitytrailsResponse.ok) {
          const securitytrailsData = await securitytrailsResponse.json();
          if (Array.isArray(securitytrailsData)) {
            setSecurityTrailsCompanyScans(securitytrailsData);
            if (securitytrailsData.length > 0) {
              const mostRecentScan = securitytrailsData.reduce((latest, scan) => {
                const scanDate = new Date(scan.created_at);
                return scanDate > new Date(latest.created_at) ? scan : latest;
              }, securitytrailsData[0]);
              setMostRecentSecurityTrailsCompanyScan(mostRecentScan);
              setMostRecentSecurityTrailsCompanyScanStatus(mostRecentScan.status);
            }
          }
        }

        // Fetch Censys Company scans
        const censysResponse = await targetFetch(
          `/api/scopetarget/${target.id}/scans/censys-company`
        );
        if (censysResponse.ok) {
          const censysData = await censysResponse.json();
          if (Array.isArray(censysData)) {
            setCensysCompanyScans(censysData);
            if (censysData.length > 0) {
              const mostRecentScan = censysData.reduce((latest, scan) => {
                const scanDate = new Date(scan.created_at);
                return scanDate > new Date(latest.created_at) ? scan : latest;
              }, censysData[0]);
              setMostRecentCensysCompanyScan(mostRecentScan);
              setMostRecentCensysCompanyScanStatus(mostRecentScan.status);
            }
          }
        }

        // Fetch Shodan Company scans
        const shodanResponse = await targetFetch(
          `/api/scopetarget/${target.id}/scans/shodan-company`
        );
        if (shodanResponse.ok) {
          const shodanData = await shodanResponse.json();
          if (Array.isArray(shodanData)) {
            setShodanCompanyScans(shodanData);
            if (shodanData.length > 0) {
              const mostRecentScan = shodanData.reduce((latest, scan) => {
                const scanDate = new Date(scan.created_at);
                return scanDate > new Date(latest.created_at) ? scan : latest;
              }, shodanData[0]);
              setMostRecentShodanCompanyScan(mostRecentScan);
              setMostRecentShodanCompanyScanStatus(mostRecentScan.status);
            }
          }
        }

        // Fetch GitHub Recon scans
        const githubResponse = await targetFetch(
          `/api/scopetarget/${target.id}/scans/github-recon`
        );
        if (githubResponse.ok) {
          const githubData = await githubResponse.json();
          if (Array.isArray(githubData)) {
            setGitHubReconScans(githubData);
            if (githubData.length > 0) {
              const mostRecentScan = githubData.reduce((latest, scan) => {
                const scanDate = new Date(scan.created_at);
                return scanDate > new Date(latest.created_at) ? scan : latest;
              }, githubData[0]);
              setMostRecentGitHubReconScan(mostRecentScan);
              setMostRecentGitHubReconScanStatus(mostRecentScan.status);
            }
          }
        }
      }
    } catch (error) {
      console.error('Error loading the scans of the scope target:', error);
    }
  };

  const handleSelect = (key, value) => {
    setSelections((prev) => ({ ...prev, [key]: value }));
    setErrorMessage('');
  };

  const handleCloseScanHistoryModal = () => setShowScanHistoryModal(false);


  const startAmassScan = () => {
    return initiateAmassScan(activeTarget, monitorScanStatus, setIsScanning, setAmassScans, setMostRecentAmassScanStatus, setDnsRecords, setSubdomains, setCloudDomains, setMostRecentAmassScan)
  }

  const startAmassIntelScan = () => {
    return initiateAmassIntelScan(activeTarget, monitorAmassIntelScanStatus, setIsAmassIntelScanning, setAmassIntelScans, setMostRecentAmassIntelScanStatus, setMostRecentAmassIntelScan, setAmassIntelNetworkRanges)
  }

  const handleOpenAmassIntelResultsModal = () => setShowAmassIntelResultsModal(true);
  const handleCloseAmassIntelResultsModal = () => setShowAmassIntelResultsModal(false);
  
  const handleOpenAmassIntelHistoryModal = () => setShowAmassIntelHistoryModal(true);
  const handleCloseAmassIntelHistoryModal = () => setShowAmassIntelHistoryModal(false);

  const startAutoScan = async () => {
    const currentTarget = activeTargetRef.current;
    const currentHttpxConfig = httpxScanConfigRef.current;

    if (!currentTarget) {
      console.error('[AutoScan] No active target');
      return;
    }

    console.log(`[AutoScan] Starting Auto Scan for target: ${currentTarget.scope_target}`);

    setAutoScanCurrentStep(AUTO_SCAN_STEPS.IDLE);
    setIsAutoScanning(false);
    setIsAutoScanPaused(false);
    setIsAutoScanPausing(false);
    setIsAutoScanCancelling(false);
    setIsConsolidating(false);
    setIsScanning(false);
    setIsSublist3rScanning(false);
    setIsAssetfinderScanning(false);
    setIsGauScanning(false);
    setIsCTLScanning(false);
    setIsSubfinderScanning(false);
    setIsHttpxScanning(false);
    setIsShuffleDNSScanning(false);
    setIsCeWLScanning(false);
    setIsGoSpiderScanning(false);
    setIsSubdomainizerScanning(false);
    setIsNucleiScreenshotScanning(false);
    setIsMetaDataScanning(false);
    setIsWildcardNucleiScanning(false);

    await new Promise(resolve => setTimeout(resolve, 100));

    try {
      const response = await fetch(
        `/api/api/auto-scan-config`
      );
      if (!response.ok) {
        throw new Error('Failed to fetch auto scan config');
      }
      const config = await response.json();
      console.log('[AutoScan] Config received from backend:', config);
      const sessionResp = await fetch(
        `/api/api/auto-scan/session/start`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            scope_target_id: currentTarget.id,
            config_snapshot: config
          })
        }
      );
      if (!sessionResp.ok) throw new Error('Failed to create auto scan session');
      const sessionData = await sessionResp.json();
      console.error(sessionData)
      if (activeTargetRef.current?.id !== currentTarget.id) return;
      setAutoScanSessionId(sessionData.session_id);

      setIsAutoScanning(true);

      // The server sequences the run now; the browser only watches. The in-page loop that used to live here
      // is why a refresh killed the scan. autoScanStatePoll below picks the run up from server state,
      // including a run this tab never started.
    } catch (error) {
      console.error('[AutoScan] Error fetching config or starting scan:', error);
    }
  };

  const waitForAutoScanCompletion = async (targetId) => {
    let phase = 'waiting_for_idle';
    let pollCount = 0;

    return new Promise((resolve) => {
      const checkState = async () => {
        if (wildfireCancelledRef.current) {
          resolve('cancelled');
          return;
        }
        pollCount++;
        try {
          const response = await fetch(`/api/api/auto-scan-state/${targetId}`);
          if (response.ok) {
            const state = await response.json();

            if (state.is_cancelled) {
              resolve('cancelled');
              return;
            }

            // If scan is paused (limit hit), cancel it and skip to next target
            if (state.is_paused && phase === 'waiting_for_complete') {
              console.log(`[Wildfire] Scan for ${targetId} paused due to limits at step ${state.current_step}. Skipping to next target.`);
              try {
                await fetch(`/api/api/auto-scan-state/${targetId}`, {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  // is_cancelled, NOT is_paused:false. This write means "abandon this target, it
                  // blew its budget" -- but the sequencer now runs server-side and reads the same
                  // row, and to it a cleared pause means "the operator pressed Resume". Saying it
                  // that way would restart the very step the cap exists to prevent. A cancel is the
                  // only signal that means stop, and the orchestrator honours it while paused.
                  body: JSON.stringify({
                    current_step: 'completed',
                    is_paused: false,
                    is_cancelled: true
                  })
                });
              } catch (err) {
                console.error('[Wildfire] Error unpausing/completing scan:', err);
              }
              resolve('limit_skipped');
              return;
            }

            const step = state.current_step;
            console.log(`[Wildfire] Poll #${pollCount} for ${targetId}: step=${step}, phase=${phase}`);

            if (phase === 'waiting_for_idle') {
              if (step === 'idle') {
                phase = 'waiting_for_start';
                console.log(`[Wildfire] Scan reset to idle for ${targetId}, waiting for first step...`);
              } else if (step && step !== 'completed') {
                phase = 'waiting_for_complete';
                console.log(`[Wildfire] Scan already running for ${targetId}, step: ${step}`);
              } else if (step === 'completed' && pollCount > 12) {
                console.log(`[Wildfire] Scan for ${targetId} appears already completed (timeout fallback)`);
                resolve('completed');
                return;
              }
            } else if (phase === 'waiting_for_start') {
              if (step && step !== 'idle' && step !== 'completed') {
                phase = 'waiting_for_complete';
                console.log(`[Wildfire] Scan started for ${targetId}, step: ${step}`);
              } else if (step === 'completed') {
                console.log(`[Wildfire] Scan for ${targetId} completed (fast finish after idle)`);
                resolve('completed');
                return;
              }
            } else if (phase === 'waiting_for_complete') {
              if (step === 'completed') {
                console.log(`[Wildfire] Scan completed for ${targetId}`);
                resolve('completed');
                return;
              }
            }
          }
        } catch (err) {
          console.error('[Wildfire] Error checking auto scan state:', err);
        }
        setTimeout(checkState, 3000);
      };
      setTimeout(checkState, 2000);
    });
  };

  const startWildfire = async (targets) => {
    setIsWildfireRunning(true);
    setWildfireCancelled(false);
    wildfireCancelledRef.current = false;
    navigate('#/global-scans');

    const wildfireStartedAt = Date.now();
    setWildfireProgress({
      targets,
      totalTargets: targets.length,
      currentIndex: 0,
      currentTarget: targets[0],
      startedAt: wildfireStartedAt,
    });

    for (let i = 0; i < targets.length; i++) {
      if (wildfireCancelledRef.current) {
        console.log('[Wildfire] Cancelled by user.');
        break;
      }

      const target = targets[i];
      console.log(`[Wildfire] Starting target ${i + 1}/${targets.length}: ${target.scope_target}`);

      setWildfireProgress((prev) => ({
        ...(prev || {}),
        targets,
        totalTargets: targets.length,
        currentIndex: i,
        currentTarget: target,
        startedAt: prev?.startedAt || wildfireStartedAt,
      }));

      await handleActiveSelect(target);
      await new Promise(resolve => setTimeout(resolve, 2000));

      if (wildfireCancelledRef.current) break;

      await startAutoScan();
      await new Promise(resolve => setTimeout(resolve, 3000));

      if (wildfireCancelledRef.current) break;

      const result = await waitForAutoScanCompletion(target.id);
      console.log(`[Wildfire] Target ${target.scope_target} finished with result: ${result}`);

      if (result === 'limit_skipped') {
        setWildfireProgress(prev => prev ? {
          ...prev,
          limitSkipped: { ...(prev.limitSkipped || {}), [target.id]: true }
        } : null);
      }

      if (result === 'cancelled' && wildfireCancelledRef.current) break;

      await new Promise(resolve => setTimeout(resolve, 2000));
    }

    setWildfireProgress(prev => prev ? {
      ...prev,
      currentIndex: prev.totalTargets
    } : null);

    setIsWildfireRunning(false);
    console.log('[Wildfire] All targets completed.');
  };

  const cancelWildfire = async () => {
    wildfireCancelledRef.current = true;
    setWildfireCancelled(true);

    if (activeTarget && isAutoScanning) {
      try {
        await fetch(`/api/api/auto-scan-state/${activeTarget.id}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            current_step: autoScanCurrentStep,
            is_paused: false,
            is_cancelled: true
          })
        });
      } catch (err) {
        console.error('[Wildfire] Error cancelling current auto scan:', err);
      }
    }
  };

  const addSlowburnLog = (progressSetter, message, type = 'info') => {
    const time = new Date().toLocaleTimeString();
    progressSetter(prev => prev ? {
      ...prev,
      log: [...(prev.log || []), { time, message, type }]
    } : null);
  };

  const startSlowburn = async (config) => {
    const { apiKey, bountyOnly } = config;
    setIsSlowburnRunning(true);
    slowburnCancelledRef.current = false;
    navigate('#/global-scans');

    setSlowburnProgress({
      programsScanned: 0,
      targetsScanned: 0,
      currentProgram: null,
      currentTarget: null,
      scannedTargets: [],
      lastCompletedTarget: null,
      startedAt: Date.now(),
      log: []
    });

    addSlowburnLog(setSlowburnProgress, 'Slowburn scan started', 'info');

    let programsScanned = 0;
    let targetsScanned = 0;
    const scannedTargets = [];

    // Discover total pages on first fetch
    let maxPage = 1;
    let discoveredMaxPage = false;

    while (!slowburnCancelledRef.current) {
      try {
        // Fetch a random program
        addSlowburnLog(setSlowburnProgress, 'Fetching random program from HackerOne...', 'info');

        const randomPage = discoveredMaxPage ? Math.floor(Math.random() * maxPage) + 1 : 1;
        const programsRes = await fetch(`/api/api/hackerone/programs?page[size]=100&page[number]=${randomPage}`, {
          headers: { 'X-HackerOne-API-Key': apiKey }
        });

        if (!programsRes.ok) {
          addSlowburnLog(setSlowburnProgress, `Failed to fetch programs (page ${randomPage}), retrying...`, 'error');
          await new Promise(r => setTimeout(r, 5000));
          continue;
        }

        const programsData = await programsRes.json();
        const programs = programsData.data || [];

        // Discover max page from pagination links
        if (!discoveredMaxPage && programsData.links) {
          const lastLink = programsData.links.last || '';
          const pageMatch = lastLink.match(/page%5Bnumber%5D=(\d+)|page\[number\]=(\d+)/);
          if (pageMatch) {
            maxPage = parseInt(pageMatch[1] || pageMatch[2], 10);
          } else if (programs.length > 0) {
            // Estimate: if first page is full, assume a few pages exist
            maxPage = programs.length >= 100 ? 5 : 1;
          }
          discoveredMaxPage = true;
          addSlowburnLog(setSlowburnProgress, `Discovered ${maxPage} page(s) of programs`, 'info');
        }

        if (programs.length === 0) {
          // Reduce max page if we hit an empty page
          if (randomPage > 1) maxPage = randomPage - 1;
          addSlowburnLog(setSlowburnProgress, `No programs found on page ${randomPage}, trying another page...`, 'info');
          continue;
        }

        // Pick a random program from the page
        const randomProgram = programs[Math.floor(Math.random() * programs.length)];
        const handle = randomProgram.attributes?.handle || randomProgram.id;

        // Check bounty filter
        if (bountyOnly) {
          const offersBounty = randomProgram.attributes?.offers_bounties;
          if (!offersBounty) {
            addSlowburnLog(setSlowburnProgress, `Skipping ${handle} (no bounty)`, 'info');
            continue;
          }
        }

        addSlowburnLog(setSlowburnProgress, `Selected program: ${handle}`, 'info');
        setSlowburnProgress(prev => prev ? { ...prev, currentProgram: handle } : null);

        if (slowburnCancelledRef.current) break;

        // Fetch program details with structured scopes
        const programRes = await fetch(`/api/api/hackerone/program?handle=${encodeURIComponent(handle)}`, {
          headers: { 'X-HackerOne-API-Key': apiKey }
        });

        if (!programRes.ok) {
          addSlowburnLog(setSlowburnProgress, `Failed to fetch program details for ${handle}`, 'error');
          continue;
        }

        const programData = await programRes.json();
        // Scopes are in relationships.structured_scopes.data, not in included
        const structuredScopes = programData.relationships?.structured_scopes?.data || [];

        // Find wildcard scope targets
        const wildcardScopes = structuredScopes.filter(item => {
          if (item.type !== 'structured-scope') return false;
          const attrs = item.attributes || {};
          if (attrs.eligible_for_submission !== true) return false;
          const assetType = (attrs.asset_type || '').toUpperCase();
          const identifier = attrs.asset_identifier || '';
          return (assetType === 'URL' || assetType === 'DOMAIN' || assetType === 'WILDCARD') &&
                 identifier.startsWith('*.');
        });

        if (wildcardScopes.length === 0) {
          addSlowburnLog(setSlowburnProgress, `No wildcard targets found for ${handle}, moving on...`, 'info');
          continue;
        }

        addSlowburnLog(setSlowburnProgress, `Found ${wildcardScopes.length} wildcard target(s) for ${handle}`, 'success');
        programsScanned++;
        setSlowburnProgress(prev => prev ? { ...prev, programsScanned } : null);

        // Scan each wildcard target
        for (const scope of wildcardScopes) {
          if (slowburnCancelledRef.current) break;

          const domain = scope.attributes.asset_identifier;
          addSlowburnLog(setSlowburnProgress, `Adding and scanning ${domain}...`, 'info');
          setSlowburnProgress(prev => prev ? { ...prev, currentTarget: domain } : null);

          // Add the wildcard target to the framework
          try {
            const addRes = await fetch('/api/scopetarget/add', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                type: 'Wildcard',
                mode: 'Passive',
                scope_target: domain,
                active: false,
              }),
            });

            if (!addRes.ok) {
              // Target might already exist, try to find it
              addSlowburnLog(setSlowburnProgress, `Target ${domain} may already exist, looking up...`, 'info');
            } else {
              addSlowburnLog(setSlowburnProgress, `Added ${domain} as Wildcard target`, 'success');
            }

            // Refresh scope targets and find the one we just added
            await fetchScopeTargets();
            await new Promise(r => setTimeout(r, 1000));

            // Find the target we just added (refetch latest)
            const readRes = await fetch('/api/scopetarget/read');
            const allTargets = readRes.ok ? await readRes.json() : [];
            const matchedTarget = allTargets.find(t => t.scope_target === domain && t.type === 'Wildcard');

            if (!matchedTarget) {
              addSlowburnLog(setSlowburnProgress, `Could not find target ${domain} after adding, skipping...`, 'error');
              continue;
            }

            if (slowburnCancelledRef.current) break;

            // Select this target as active
            await handleActiveSelect(matchedTarget);
            await new Promise(r => setTimeout(r, 2000));

            if (slowburnCancelledRef.current) break;

            // Start auto scan
            addSlowburnLog(setSlowburnProgress, `Starting Auto Scan for ${domain}...`, 'info');
            await startAutoScan();
            await new Promise(r => setTimeout(r, 3000));

            if (slowburnCancelledRef.current) break;

            // Wait for completion
            const result = await waitForSlowburnScanCompletion(matchedTarget.id);
            if (result === 'limit_skipped') {
              addSlowburnLog(setSlowburnProgress, `${domain} - limit reached, skipping to next target`, 'info');
            } else {
              addSlowburnLog(setSlowburnProgress, `${domain} finished: ${result}`, result === 'completed' ? 'success' : 'info');
            }

            // Fetch stats for completed target
            const statsRes = await Promise.all([
              fetch(`/api/consolidated-subdomains/${matchedTarget.id}`).catch(() => null),
              fetch(`/api/scopetarget/${matchedTarget.id}/scans/httpx`).catch(() => null),
              fetch(`/api/scopetarget/${matchedTarget.id}/scans/nuclei`).catch(() => null),
            ]);

            let subdomains = 0, webServers = 0, nucleiTotal = 0;
            if (statsRes[0]?.ok) {
              const d = await statsRes[0].json();
              subdomains = d.count || 0;
            }
            if (statsRes[1]?.ok) {
              const d = await statsRes[1].json();
              if (d.scans?.length > 0) {
                const latest = d.scans.reduce((a, b) => new Date(b.created_at) > new Date(a.created_at) ? b : a);
                webServers = latest.result ? latest.result.split('\n').filter(l => l.trim()).length : 0;
              }
            }
            if (statsRes[2]?.ok) {
              const scans = await statsRes[2].json();
              if (Array.isArray(scans)) {
                const successScans = scans.filter(sc => sc.status === 'success' && sc.result);
                if (successScans.length > 0) {
                  const latest = successScans.reduce((a, b) => new Date(b.created_at) > new Date(a.created_at) ? b : a);
                  try {
                    const findings = JSON.parse(latest.result);
                    nucleiTotal = Array.isArray(findings) ? findings.length : 0;
                  } catch {}
                }
              }
            }

            addSlowburnLog(setSlowburnProgress, `${domain} results - ${subdomains} subdomains, ${webServers} live servers, ${nucleiTotal} nuclei findings`, 'success');

            targetsScanned++;
            const targetEntry = { program: handle, target: domain, subdomains, webServers, nucleiTotal };
            scannedTargets.push(targetEntry);

            setSlowburnProgress(prev => prev ? {
              ...prev,
              targetsScanned,
              scannedTargets: [...scannedTargets],
              lastCompletedTarget: domain,
              currentTarget: null
            } : null);

            await new Promise(r => setTimeout(r, 2000));

          } catch (err) {
            addSlowburnLog(setSlowburnProgress, `Error scanning ${domain}: ${err.message}`, 'error');
            console.error('[Slowburn] Error scanning target:', err);
          }
        }

      } catch (err) {
        addSlowburnLog(setSlowburnProgress, `Unexpected error: ${err.message}`, 'error');
        console.error('[Slowburn] Unexpected error:', err);
        await new Promise(r => setTimeout(r, 5000));
      }
    }

    addSlowburnLog(setSlowburnProgress, 'Slowburn scan stopped', 'info');
    setIsSlowburnRunning(false);
    console.log('[Slowburn] Scan stopped.');
  };

  const waitForSlowburnScanCompletion = async (targetId) => {
    let phase = 'waiting_for_idle';
    let pollCount = 0;

    return new Promise((resolve) => {
      const checkState = async () => {
        if (slowburnCancelledRef.current) {
          resolve('cancelled');
          return;
        }
        pollCount++;
        try {
          const response = await fetch(`/api/api/auto-scan-state/${targetId}`);
          if (response.ok) {
            const state = await response.json();

            if (state.is_cancelled) {
              resolve('cancelled');
              return;
            }

            // If scan is paused (limit hit), cancel it and skip to next target
            if (state.is_paused && phase === 'waiting_for_complete') {
              console.log(`[Slowburn] Scan for ${targetId} paused due to limits at step ${state.current_step}. Skipping to next target.`);
              addSlowburnLog(setSlowburnProgress, `Subdomain/web server limit reached at ${state.current_step}. Skipping to next target.`, 'info');
              try {
                await fetch(`/api/api/auto-scan-state/${targetId}`, {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  // is_cancelled, NOT is_paused:false. This write means "abandon this target, it
                  // blew its budget" -- but the sequencer now runs server-side and reads the same
                  // row, and to it a cleared pause means "the operator pressed Resume". Saying it
                  // that way would restart the very step the cap exists to prevent. A cancel is the
                  // only signal that means stop, and the orchestrator honours it while paused.
                  body: JSON.stringify({
                    current_step: 'completed',
                    is_paused: false,
                    is_cancelled: true
                  })
                });
              } catch (err) {
                console.error('[Slowburn] Error unpausing/completing scan:', err);
              }
              resolve('limit_skipped');
              return;
            }

            const step = state.current_step;

            if (phase === 'waiting_for_idle') {
              if (step === 'idle') {
                phase = 'waiting_for_start';
              } else if (step && step !== 'completed') {
                phase = 'waiting_for_complete';
              } else if (step === 'completed' && pollCount > 12) {
                resolve('completed');
                return;
              }
            } else if (phase === 'waiting_for_start') {
              if (step && step !== 'idle' && step !== 'completed') {
                phase = 'waiting_for_complete';
              } else if (step === 'completed') {
                resolve('completed');
                return;
              }
            } else if (phase === 'waiting_for_complete') {
              if (step === 'completed') {
                resolve('completed');
                return;
              }
            }
          }
        } catch (err) {
          console.error('[Slowburn] Error checking auto scan state:', err);
        }
        setTimeout(checkState, 3000);
      };
      setTimeout(checkState, 2000);
    });
  };

  const cancelSlowburn = async () => {
    slowburnCancelledRef.current = true;
    addSlowburnLog(setSlowburnProgress, 'Cancelling Slowburn scan...', 'info');

    if (activeTarget && isAutoScanning) {
      try {
        await fetch(`/api/api/auto-scan-state/${activeTarget.id}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            current_step: autoScanCurrentStep,
            is_paused: false,
            is_cancelled: true
          })
        });
      } catch (err) {
        console.error('[Slowburn] Error cancelling current auto scan:', err);
      }
    }
  };

  const startHttpxScan = () => {
    return initiateHttpxScan(
      activeTarget,
      monitorHttpxScanStatus,
      setIsHttpxScanning,
      setHttpxScans,
      setMostRecentHttpxScanStatus,
      setMostRecentHttpxScan,
      null,
      httpxScanConfig
    );
  };

  const startGauScan = () => {
    return initiateGauScan(
      activeTarget,
      monitorGauScanStatus,
      setIsGauScanning,
      setGauScans,
      setMostRecentGauScanStatus,
      setMostRecentGauScan
    );
  };

  const startSublist3rScan = () => {
    return initiateSublist3rScan(
      activeTarget,
      monitorSublist3rScanStatus,
      setIsSublist3rScanning,
      setSublist3rScans,
      setMostRecentSublist3rScanStatus,
      setMostRecentSublist3rScan
    );
  };

  const startAssetfinderScan = () => {
    return initiateAssetfinderScan(
      activeTarget,
      monitorAssetfinderScanStatus,
      setIsAssetfinderScanning,
      setAssetfinderScans,
      setMostRecentAssetfinderScanStatus,
      setMostRecentAssetfinderScan
    );
  };

  const startCTLScan = () => {
    return initiateCTLScan(
      activeTarget,
      monitorCTLScanStatus,
      setIsCTLScanning,
      setCTLScans,
      setMostRecentCTLScanStatus,
      setMostRecentCTLScan
    );
  };

  const startCTLCompanyScan = () => {
    return initiateCTLCompanyScan(
      activeTarget,
      monitorCTLCompanyScanStatus,
      setIsCTLCompanyScanning,
      setCTLCompanyScans,
      setMostRecentCTLCompanyScanStatus,
      setMostRecentCTLCompanyScan
    );
  };

  const startCloudEnumScan = () => {
    return initiateCloudEnumScan(
      activeTarget,
      monitorCloudEnumScanStatus,
      setIsCloudEnumScanning,
      setCloudEnumScans,
      setMostRecentCloudEnumScanStatus,
      setMostRecentCloudEnumScan
    );
  };

  const startMetabigorCompanyScan = () => {
    return initiateMetabigorCompanyScan(
      activeTarget,
      monitorMetabigorCompanyScanStatus,
      setIsMetabigorCompanyScanning,
      setMetabigorCompanyScans,
      setMostRecentMetabigorCompanyScanStatus,
      setMostRecentMetabigorCompanyScan,
      setMetabigorNetworkRanges
    );
  };

  const startSubfinderScan = () => {
    return initiateSubfinderScan(
      activeTarget,
      monitorSubfinderScanStatus,
      setIsSubfinderScanning,
      setSubfinderScans,
      setMostRecentSubfinderScanStatus,
      setMostRecentSubfinderScan
    );
  };

  const startShuffleDNSScan = () => {
    return initiateShuffleDNSScan(
      activeTarget,
      monitorShuffleDNSScanStatus,
      setIsShuffleDNSScanning,
      setShuffleDNSScans,
      setMostRecentShuffleDNSScanStatus,
      setMostRecentShuffleDNSScan
    );
  };

  const startCeWLScan = () => {
    return initiateCeWLScan(
      activeTarget,
      monitorCeWLScanStatus, // poll the actual CeWL scan status so the spinner stops on completion
      setIsCeWLScanning,
      setCeWLScans,
      setMostRecentCeWLScanStatus,
      setMostRecentCeWLScan
    );
  };

  const startGoSpiderScan = () => {
    return initiateGoSpiderScan(
      activeTarget,
      monitorGoSpiderScanStatus,
      setIsGoSpiderScanning,
      setGoSpiderScans,
      setMostRecentGoSpiderScanStatus,
      setMostRecentGoSpiderScan
    );
  };

  const startSubdomainizerScan = () => {
    return initiateSubdomainizerScan(
      activeTarget,
      monitorSubdomainizerScanStatus,
      setIsSubdomainizerScanning,
      setSubdomainizerScans,
      setMostRecentSubdomainizerScanStatus,
      setMostRecentSubdomainizerScan
    );
  };

  const renderScanId = (scanId) => {
    if (scanId === 'No scans available' || scanId === 'No scan ID available') {
      return <span>{scanId}</span>;
    }
    
    const handleCopy = async () => {
      const success = await copyToClipboard(scanId);
      if (success) {
        setToastTitle('Success');
        setToastMessage('Scan ID copied to clipboard');
        setShowToast(true);
        setTimeout(() => setShowToast(false), 3000); // Hide after 3 seconds
      }
    };

    return (
      <span className="scan-id-container">
        {scanId}
        <button 
          onClick={handleCopy}
          className="copy-button"
          title="Copy Scan ID"
          style={{
            background: 'none',
            border: 'none',
            cursor: 'pointer',
            padding: '4px',
          }}
        >
          <i className="bi bi-clipboard" aria-hidden="true" />
        </button>
      </span>
    );
  };

  const handleOpenInfraModal = () => setShowInfraModal(true);
  const handleCloseInfraModal = () => setShowInfraModal(false);

  const handleCloseHttpxResultsModal = () => setShowHttpxResultsModal(false);
  const handleOpenHttpxResultsModal = () => setShowHttpxResultsModal(true);

  const handleCloseGauResultsModal = () => setShowGauResultsModal(false);
  const handleOpenGauResultsModal = () => setShowGauResultsModal(true);

  const handleCloseSublist3rResultsModal = () => setShowSublist3rResultsModal(false);
  const handleOpenSublist3rResultsModal = () => setShowSublist3rResultsModal(true);

  const handleCloseAssetfinderResultsModal = () => setShowAssetfinderResultsModal(false);
  const handleOpenAssetfinderResultsModal = () => setShowAssetfinderResultsModal(true);

  const handleCloseCTLResultsModal = () => setShowCTLResultsModal(false);
  const handleOpenCTLResultsModal = () => setShowCTLResultsModal(true);

  const handleCloseCTLCompanyResultsModal = () => setShowCTLCompanyResultsModal(false);
  const handleOpenCTLCompanyResultsModal = () => setShowCTLCompanyResultsModal(true);
  
  const handleCloseCTLCompanyHistoryModal = () => setShowCTLCompanyHistoryModal(false);
  const handleOpenCTLCompanyHistoryModal = () => setShowCTLCompanyHistoryModal(true);

    const handleCloseCloudEnumResultsModal = () => setShowCloudEnumResultsModal(false);
  const handleOpenCloudEnumResultsModal = () => setShowCloudEnumResultsModal(true);

  const handleCloseCloudEnumHistoryModal = () => setShowCloudEnumHistoryModal(false);
  const handleOpenCloudEnumHistoryModal = () => setShowCloudEnumHistoryModal(true);

  const handleCloseCloudEnumConfigModal = () => setShowCloudEnumConfigModal(false);
  const handleOpenCloudEnumConfigModal = () => setShowCloudEnumConfigModal(true);

  const handleCloudEnumConfigSave = async (config) => {
    console.log('Cloud Enum configuration saved:', config);
  };

  const handleCloseNucleiConfigModal = () => setShowNucleiConfigModal(false);
  const handleOpenNucleiConfigModal = () => setShowNucleiConfigModal(true);

  const fetchWildcardNucleiTargets = async (targetId) => {
    const response = await targetFetch(`/api/scopetarget/${targetId}/wildcard-nuclei-targets`);
    if (!response.ok) throw new Error(`Could not load the live web servers (HTTP ${response.status})`);
    const data = await response.json();
    return (data.targets || []).map((t) => t?.url).filter(Boolean);
  };

  const loadNucleiConfig = async () => {
    if (!activeTarget?.id) return;

    setNucleiConfig(null);
    try {
      const response = await targetFetch(
        `/api/nuclei-config/${activeTarget.id}`
      );

      if (response.ok) {
        const config = await response.json();

        if (!config.templates || config.templates.length === 0) {
          config.templates = DEFAULT_NUCLEI_TEMPLATES;
        }
        if (!config.severities || config.severities.length === 0) {
          config.severities = DEFAULT_NUCLEI_SEVERITIES;
        }

        if (!config.targets || config.targets.length === 0) {
          try {
            let autoTargets = [];
            if (activeTarget.type === 'Wildcard') {
              autoTargets = await fetchWildcardNucleiTargets(activeTarget.id);
            } else {
              const assetsResp = await targetFetch(`/api/attack-surface-assets/${activeTarget.id}`);
              if (assetsResp.ok) {
                const data = await assetsResp.json();
                if (data.assets && Array.isArray(data.assets)) {
                  autoTargets = data.assets.map(a => a.id).filter(Boolean);
                }
              }
            }

            if (autoTargets.length > 0) {
              config.targets = autoTargets;
              config.target_mode = activeTarget.type === 'Wildcard' ? 'httpx' : 'attack_surface';

              // A Wildcard list is saved by startWildcardNucleiScan, so later live servers still join it.
              if (activeTarget.type !== 'Wildcard') {
                await targetFetch(`/api/nuclei-config/${activeTarget.id}`, {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify(config),
                });
              }
            }
          } catch (targetErr) {
            console.error('Error auto-populating Nuclei targets:', targetErr);
          }
        }

        if (activeTargetRef.current?.id === activeTarget.id) setNucleiConfig(config);
      }
    } catch (error) {
      console.error('Error loading Nuclei config:', error);
    }
  };

  const handleNucleiConfigSave = async (config) => {
    console.log('Nuclei configuration saved:', config);
    if (activeTargetRef.current?.id === activeTarget?.id) setNucleiConfig(config);
  };

  const isNucleiScanDisabled = () => {
    if (!nucleiConfig || !nucleiConfig.targets || !Array.isArray(nucleiConfig.targets) || nucleiConfig.targets.length === 0) return true;
    const hasCategories = nucleiConfig.templates && Array.isArray(nucleiConfig.templates) && nucleiConfig.templates.length > 0;
    const hasIndividualTemplates = nucleiConfig.template_ids && Array.isArray(nucleiConfig.template_ids) && nucleiConfig.template_ids.length > 0;
    return !hasCategories && !hasIndividualTemplates;
  };

  const getNucleiSelectedTargetsCount = () => {
    if (!nucleiConfig?.targets || !Array.isArray(nucleiConfig.targets)) return 0;
    return nucleiConfig.targets.length;
  };

  const getNucleiSelectedTemplatesCount = () => {
    let count = 0;
    if (nucleiConfig?.templates && Array.isArray(nucleiConfig.templates)) count += nucleiConfig.templates.length;
    if (nucleiConfig?.template_ids && Array.isArray(nucleiConfig.template_ids)) count += nucleiConfig.template_ids.length;
    return count;
  };

  const getNucleiEstimatedScanTime = () => {
    const targetCount = getNucleiSelectedTargetsCount();
    const templateCount = getNucleiSelectedTemplatesCount();
    
    if (targetCount === 0 || templateCount === 0) return "0 min";
    
    const estimatedSeconds = (targetCount * templateCount) * 0.5;
    const estimatedMinutes = Math.ceil(estimatedSeconds / 60);
    
    if (estimatedMinutes < 60) {
      return `${estimatedMinutes} min`;
    } else {
      const hours = Math.floor(estimatedMinutes / 60);
      const remainingMinutes = estimatedMinutes % 60;
      return remainingMinutes > 0 ? `${hours}h ${remainingMinutes}m` : `${hours}h`;
    }
  };

  const getNucleiTotalFindings = () => {
    if (!mostRecentNucleiScan?.result) return 0;
    
    try {
      let findings = [];
      if (typeof mostRecentNucleiScan.result === 'string') {
        findings = JSON.parse(mostRecentNucleiScan.result);
      } else if (Array.isArray(mostRecentNucleiScan.result)) {
        findings = mostRecentNucleiScan.result;
      }
      return Array.isArray(findings) ? findings.length : 0;
    } catch (error) {
      return 0;
    }
  };

  const getNucleiImpactfulFindings = () => {
    if (!mostRecentNucleiScan?.result) return 0;
    
    try {
      let findings = [];
      if (typeof mostRecentNucleiScan.result === 'string') {
        findings = JSON.parse(mostRecentNucleiScan.result);
      } else if (Array.isArray(mostRecentNucleiScan.result)) {
        findings = mostRecentNucleiScan.result;
      }
      
      if (!Array.isArray(findings)) return 0;
      
      console.log('[getNucleiImpactfulFindings] Total findings:', findings.length);
      
      const impactfulFindings = findings.filter(finding => {
        const severity = finding.info?.severity?.toLowerCase();
        const isImpactful = severity && severity !== 'info' && severity !== 'informational';
        if (isImpactful) {
          console.log('[getNucleiImpactfulFindings] Impactful finding:', {
            template: finding.template_id,
            severity: severity,
            name: finding.info?.name
          });
        }
        return isImpactful;
      });
      
      console.log('[getNucleiImpactfulFindings] Impactful findings count:', impactfulFindings.length);
      return impactfulFindings.length;
    } catch (error) {
      console.error('[getNucleiImpactfulFindings] Error:', error);
      return 0;
    }
  };

  const handleOpenNucleiResultsModal = () => setShowNucleiResultsModal(true);
  const handleCloseNucleiResultsModal = () => setShowNucleiResultsModal(false);

  const handleOpenNucleiHistoryModal = () => setShowNucleiHistoryModal(true);
  const handleCloseNucleiHistoryModal = () => setShowNucleiHistoryModal(false);

  const handleCloseWildcardNucleiConfigModal = () => setShowWildcardNucleiConfigModal(false);
  const handleOpenWildcardNucleiConfigModal = () => setShowWildcardNucleiConfigModal(true);

  const loadWildcardNucleiConfig = async () => {
    if (!activeTarget?.id) return;

    setWildcardNucleiConfig(null);
    try {
      const response = await targetFetch(`/api/nuclei-config/${activeTarget.id}`);
      if (response.ok) {
        // unsaved and autoTargets stay in memory: the first Run saves what was filled in here.
        const config = await response.json();

        if (!config.templates || config.templates.length === 0) {
          config.templates = DEFAULT_NUCLEI_TEMPLATES;
          config.unsaved = true;
        }
        if (!config.severities || config.severities.length === 0) {
          config.severities = DEFAULT_NUCLEI_SEVERITIES;
          config.unsaved = true;
        }

        if (!config.targets || config.targets.length === 0) {
          try {
            const httpxTargets = await fetchWildcardNucleiTargets(activeTarget.id);
            if (httpxTargets.length > 0) {
              config.targets = httpxTargets;
              config.target_mode = 'httpx';
              config.unsaved = true;
              config.autoTargets = true;
            }
          } catch (targetErr) {
            console.error('Error auto-populating Nuclei targets:', targetErr);
          }
        }

        if (activeTargetRef.current?.id === activeTarget.id) setWildcardNucleiConfig(config);
      }
    } catch (error) {
      console.error('Error loading Wildcard Nuclei config:', error);
    }
  };

  const handleWildcardNucleiConfigSave = async (config) => {
    if (activeTargetRef.current?.id === activeTarget?.id) setWildcardNucleiConfig(config);
  };

  const isWildcardNucleiScanDisabled = () => {
    return !wildcardNucleiConfig ||
           !wildcardNucleiConfig.targets ||
           !Array.isArray(wildcardNucleiConfig.targets) ||
           wildcardNucleiConfig.targets.length === 0 ||
           ((!wildcardNucleiConfig.templates || !Array.isArray(wildcardNucleiConfig.templates) || wildcardNucleiConfig.templates.length === 0) &&
            (!wildcardNucleiConfig.template_ids || !Array.isArray(wildcardNucleiConfig.template_ids) || wildcardNucleiConfig.template_ids.length === 0));
  };

  const getWildcardNucleiSelectedTargetsCount = () => {
    if (!wildcardNucleiConfig?.targets || !Array.isArray(wildcardNucleiConfig.targets)) return 0;
    return wildcardNucleiConfig.targets.length;
  };

  const getWildcardNucleiSelectedTemplatesCount = () => {
    let count = 0;
    if (wildcardNucleiConfig?.templates && Array.isArray(wildcardNucleiConfig.templates)) count += wildcardNucleiConfig.templates.length;
    if (wildcardNucleiConfig?.template_ids && Array.isArray(wildcardNucleiConfig.template_ids)) count += wildcardNucleiConfig.template_ids.length;
    return count;
  };

  const getWildcardNucleiTotalFindings = () => {
    if (!mostRecentWildcardNucleiScan?.result) return 0;
    try {
      let findings = [];
      if (typeof mostRecentWildcardNucleiScan.result === 'string') {
        findings = JSON.parse(mostRecentWildcardNucleiScan.result);
      } else if (Array.isArray(mostRecentWildcardNucleiScan.result)) {
        findings = mostRecentWildcardNucleiScan.result;
      }
      return Array.isArray(findings) ? findings.length : 0;
    } catch (error) { return 0; }
  };

  const getWildcardNucleiImpactfulFindings = () => {
    if (!mostRecentWildcardNucleiScan?.result) return 0;
    try {
      let findings = [];
      if (typeof mostRecentWildcardNucleiScan.result === 'string') {
        findings = JSON.parse(mostRecentWildcardNucleiScan.result);
      } else if (Array.isArray(mostRecentWildcardNucleiScan.result)) {
        findings = mostRecentWildcardNucleiScan.result;
      }
      if (!Array.isArray(findings)) return 0;
      return findings.filter(f => {
        const sev = f.info?.severity?.toLowerCase();
        return sev && sev !== 'info' && sev !== 'informational';
      }).length;
    } catch (error) { return 0; }
  };

  const handleOpenWildcardNucleiResultsModal = () => setShowWildcardNucleiResultsModal(true);
  const handleCloseWildcardNucleiResultsModal = () => setShowWildcardNucleiResultsModal(false);

  const handleOpenWildcardNucleiHistoryModal = () => setShowWildcardNucleiHistoryModal(true);
  const handleCloseWildcardNucleiHistoryModal = () => setShowWildcardNucleiHistoryModal(false);

  const startWildcardNucleiScan = async () => {
    if (wildcardNucleiConfig?.unsaved) {
      const { unsaved, autoTargets, ...config } = wildcardNucleiConfig;
      try {
        if (autoTargets) {
          const latest = await fetchWildcardNucleiTargets(activeTarget.id);
          if (latest.length > 0) config.targets = latest;
        }
        const response = await targetFetch(`/api/nuclei-config/${activeTarget.id}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(config),
        });
        if (!response.ok) throw new Error((await response.text()) || `HTTP ${response.status}`);
      } catch (error) {
        notifyScanError('nuclei', error);
        return false;
      }
      if (activeTargetRef.current?.id === activeTarget.id) setWildcardNucleiConfig(config);
    }
    return initiateNucleiScan(
      activeTarget,
      monitorNucleiScanStatus,
      setIsWildcardNucleiScanning,
      setWildcardNucleiScans,
      setMostRecentWildcardNucleiScanStatus,
      setMostRecentWildcardNucleiScan,
      setActiveWildcardNucleiScan
    );
  };

  const handleCloseKatanaCompanyResultsModal = () => setShowKatanaCompanyResultsModal(false);
  const handleOpenKatanaCompanyResultsModal = () => setShowKatanaCompanyResultsModal(true);

  const handleCloseKatanaCompanyHistoryModal = () => setShowKatanaCompanyHistoryModal(false);
  const handleOpenKatanaCompanyHistoryModal = () => setShowKatanaCompanyHistoryModal(true);

  const handleCloseKatanaCompanyConfigModal = () => setShowKatanaCompanyConfigModal(false);
  const handleCloseExploreAttackSurfaceModal = () => setShowExploreAttackSurfaceModal(false);
  const handleOpenExploreAttackSurfaceModal = () => setShowExploreAttackSurfaceModal(true);
  const handleCloseAttackSurfaceVisualizationModal = () => setShowAttackSurfaceVisualizationModal(false);
  const handleOpenAttackSurfaceVisualizationModal = () => setShowAttackSurfaceVisualizationModal(true);
  const handleCloseManageAttackSurfaceModal = () => setShowManageAttackSurfaceModal(false);
  const handleOpenManageAttackSurfaceModal = () => setShowManageAttackSurfaceModal(true);
  const handleAttackSurfaceAssetChange = () => {
    if (activeTarget) {
      fetchAttackSurfaceAssetCounts(activeTarget, setAttackSurfaceASNsCount, setAttackSurfaceNetworkRangesCount, setAttackSurfaceIPAddressesCount, setAttackSurfaceLiveWebServersCount, setAttackSurfaceCloudAssetsCount, setAttackSurfaceFQDNsCount);
    }
  };
  const handleOpenKatanaCompanyConfigModal = () => setShowKatanaCompanyConfigModal(true);

  const handleKatanaCompanyConfigSave = async (config) => {
    console.log('Katana Company config saved:', config);
  };

  const startKatanaCompanyScan = async () => {
    if (!activeTarget) {
      console.error('No active target selected');
      return;
    }

    try {
      const response = await targetFetch(
        `/api/katana-company-config/${activeTarget.id}`
      );
      
      if (!response.ok) {
        console.error('No Katana Company configuration found');
        setToastTitle('Configuration Required');
        setToastMessage('Please configure domains in the Katana Company configuration before starting the scan.');
        setShowToast(true);
        setTimeout(() => setShowToast(false), 5000);
        return false;
      }

          const config = await response.json();
    
    // Combine all selected domains from different sources
    const allDomains = [
      ...(config.selected_domains || []),
      ...(config.selected_wildcard_domains || []),
      ...(config.selected_live_web_servers || [])
    ];
    
    if (!allDomains || allDomains.length === 0) {
      console.error('No domains configured for Katana Company scan');
      setToastTitle('Configuration Required');
      setToastMessage('Please select domains in the Katana Company configuration before starting the scan.');
      setShowToast(true);
      setTimeout(() => setShowToast(false), 5000);
      return false;
    }

    return await initiateKatanaCompanyScan(
      activeTarget,
      allDomains,
        setIsKatanaCompanyScanning,
        setKatanaCompanyScans,
        setMostRecentKatanaCompanyScan,
        setMostRecentKatanaCompanyScanStatus,
        setKatanaCompanyCloudAssets
      );
    } catch (error) {
      console.error('Error starting Katana Company scan:', error);
      setToastTitle('Error');
      setToastMessage('Failed to start Katana Company scan. Please try again.');
      setShowToast(true);
      setTimeout(() => setShowToast(false), 5000);
      return false;
    }
  };

  const handleCloseMetabigorCompanyResultsModal = () => setShowMetabigorCompanyResultsModal(false);
  const handleOpenMetabigorCompanyResultsModal = () => setShowMetabigorCompanyResultsModal(true);
  
  const handleCloseMetabigorCompanyHistoryModal = () => setShowMetabigorCompanyHistoryModal(false);
  const handleOpenMetabigorCompanyHistoryModal = () => setShowMetabigorCompanyHistoryModal(true);

  const handleCloseGoogleDorkingResultsModal = () => setShowGoogleDorkingResultsModal(false);
  const handleOpenGoogleDorkingResultsModal = () => setShowGoogleDorkingResultsModal(true);

  const handleCloseGoogleDorkingManualModal = () => setShowGoogleDorkingManualModal(false);
  const handleOpenGoogleDorkingManualModal = () => setShowGoogleDorkingManualModal(true);

  const startGoogleDorkingManualScan = () => {
    setShowGoogleDorkingManualModal(true);
  };

  const handleGoogleDorkingDomainAdd = async (domain) => {
    if (!activeTarget) {
      setGoogleDorkingError('No active target selected');
      return;
    }

    // Check if domain already exists in the current list
    const domainExists = googleDorkingDomains.some(existingDomain => 
      existingDomain.domain.toLowerCase() === domain.toLowerCase()
    );

    if (domainExists) {
      setGoogleDorkingError(`Domain "${domain}" already exists in the list`);
      return;
    }

    try {
      const response = await targetFetch(`/api/api/google-dorking-domains`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          scope_target_id: activeTarget.id,
          domain: domain,
        }),
      });

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.message || 'Failed to add domain');
      }

      // Refresh the domains list
      await fetchGoogleDorkingDomains();
      setGoogleDorkingError('');
      setToastTitle('Success');
      setToastMessage('Domain added successfully');
      setShowToast(true);
      setTimeout(() => setShowToast(false), 3000);
    } catch (error) {
      console.error('Error adding domain:', error);
      setGoogleDorkingError(error.message || 'Failed to add domain');
    }
  };

  const fetchGoogleDorkingDomains = async () => {
    if (!activeTarget) return;

    try {
      const response = await targetFetch(
        `/api/api/google-dorking-domains/${activeTarget.id}`
      );
      if (response.ok) {
        const domains = await response.json();
        setGoogleDorkingDomains(domains);
      }
    } catch (error) {
      console.error('Error fetching Google dorking domains:', error);
    }
  };

  const fetchNucleiScans = async (activeTarget, setNucleiScans, setMostRecentNucleiScan, setMostRecentNucleiScanStatus, setActiveNucleiScan, setIsNucleiScanning) => {
    if (!activeTarget) return;

    try {
      console.log('[fetchNucleiScans] Fetching nuclei scans for target:', activeTarget.id);
      const response = await targetFetch(
        `/api/scopetarget/${activeTarget.id}/scans/nuclei`
      );

      if (response.ok) {
        const scans = await response.json();
        console.log('[fetchNucleiScans] Received nuclei scans:', scans);
        
        if (Array.isArray(scans)) {
          setNucleiScans(scans);
          
          if (scans.length > 0) {
            const mostRecentScan = scans[0]; // Assuming scans are sorted by most recent first
            console.log('[fetchNucleiScans] Most recent scan:', mostRecentScan);
            setMostRecentNucleiScan(mostRecentScan);
            setMostRecentNucleiScanStatus(mostRecentScan.status);
            setActiveNucleiScan(mostRecentScan);
            if (isLiveScanOf(activeTarget, mostRecentScan)) {
              setIsNucleiScanning(true);
              monitorNucleiScanStatus(mostRecentScan.scan_id, setIsNucleiScanning, setNucleiScans, setMostRecentNucleiScanStatus, setMostRecentNucleiScan, activeTarget.id, setActiveNucleiScan);
            }
          } else {
            console.log('[fetchNucleiScans] No nuclei scans found');
            setMostRecentNucleiScan(null);
            setMostRecentNucleiScanStatus(null);
            setActiveNucleiScan(null);
          }
        }
      } else {
        console.error('[fetchNucleiScans] Failed to fetch nuclei scans:', response.status, response.statusText);
      }
    } catch (error) {
      console.error('[fetchNucleiScans] Error fetching nuclei scans:', error);
    }
  };

  const deleteGoogleDorkingDomain = async (domainId) => {
    try {
      const response = await targetFetch(
        `/api/api/google-dorking-domains/${domainId}`,
        { method: 'DELETE' }
      );

      if (!response.ok) {
        throw new Error('Failed to delete domain');
      }

      // Refresh the domains list
      await fetchGoogleDorkingDomains();
      setToastTitle('Success');
      setToastMessage('Domain deleted successfully');
      setShowToast(true);
      setTimeout(() => setShowToast(false), 3000);
    } catch (error) {
      console.error('Error deleting domain:', error);
      setGoogleDorkingError('Failed to delete domain');
    }
  };

  const handleCloseSubfinderResultsModal = () => setShowSubfinderResultsModal(false);
  const handleOpenSubfinderResultsModal = () => setShowSubfinderResultsModal(true);

  const handleCloseShuffleDNSResultsModal = () => setShowShuffleDNSResultsModal(false);
  const handleOpenShuffleDNSResultsModal = () => setShowShuffleDNSResultsModal(true);

  const handleCloseReconResultsModal = () => setShowReconResultsModal(false);
  const handleOpenReconResultsModal = () => setShowReconResultsModal(true);

  const handleConsolidate = async () => {
    const target = activeTargetRef.current;
    if (!target) return;
    
    setIsConsolidating(true);
    try {
      const result = await consolidateSubdomains(target);
      if (result) {
        await fetchConsolidatedSubdomains(target, setConsolidatedSubdomains, setConsolidatedCount);
      }
    } catch (error) {
      console.error('Error during consolidation:', error);
    } finally {
      setIsConsolidating(false);
    }
  };

  const handleConsolidateCompanyDomains = async () => {
    if (!activeTarget) return;
    
    setIsConsolidatingCompanyDomains(true);
    try {
      const result = await consolidateCompanyDomains(activeTarget);
      if (result) {
        await fetchConsolidatedCompanyDomains(activeTarget, setConsolidatedCompanyDomains, setConsolidatedCompanyDomainsCount);
      }
    } catch (error) {
      console.error('Error during company domain consolidation:', error);
    } finally {
      setIsConsolidatingCompanyDomains(false);
    }
  };

  const handleConsolidateAttackSurface = async () => {
    if (!activeTarget) return;
    
    setIsConsolidatingAttackSurface(true);
    try {
      const result = await consolidateAttackSurface(activeTarget);
      if (result) {
        console.log('Attack surface consolidation result:', result);
        setConsolidatedAttackSurfaceResult(result);
        
        // Fetch updated counts after consolidation
        try {
          const response = await targetFetch(
            `/api/attack-surface-asset-counts/${activeTarget.id}`,
            {
              method: 'GET',
              headers: {
                'Content-Type': 'application/json',
              },
            }
          );
          
          if (response.ok) {
            const data = await response.json();
            setAttackSurfaceASNsCount(data.asns || 0);
            setAttackSurfaceNetworkRangesCount(data.network_ranges || 0);
            setAttackSurfaceIPAddressesCount(data.ip_addresses || 0);
            setAttackSurfaceLiveWebServersCount(data.live_web_servers || 0);
            setAttackSurfaceCloudAssetsCount(data.cloud_assets || 0);
            setAttackSurfaceFQDNsCount(data.fqdns || 0);
          }
        } catch (countError) {
          console.error('Error fetching attack surface asset counts:', countError);
        }
      }
    } catch (error) {
      console.error('Error during attack surface consolidation:', error);
    } finally {
      setIsConsolidatingAttackSurface(false);
    }
  };

  const handleInvestigateFQDNs = async () => {
    if (!activeTarget) return;
    
    setIsInvestigatingFQDNs(true);
    try {
      const result = await investigateFQDNs(activeTarget);
      if (result) {
        console.log('FQDN investigation result:', result);
        
        // Fetch updated counts after investigation
        try {
          const response = await targetFetch(
            `/api/attack-surface-asset-counts/${activeTarget.id}`,
            {
              method: 'GET',
              headers: {
                'Content-Type': 'application/json',
              },
            }
          );
          
          if (response.ok) {
            const data = await response.json();
            setAttackSurfaceASNsCount(data.asns || 0);
            setAttackSurfaceNetworkRangesCount(data.network_ranges || 0);
            setAttackSurfaceIPAddressesCount(data.ip_addresses || 0);
            setAttackSurfaceLiveWebServersCount(data.live_web_servers || 0);
            setAttackSurfaceCloudAssetsCount(data.cloud_assets || 0);
            setAttackSurfaceFQDNsCount(data.fqdns || 0);
          }
        } catch (error) {
          console.error('Error fetching updated asset counts:', error);
        }
      }
    } catch (error) {
      console.error('Error investigating FQDNs:', error);
    } finally {
      setIsInvestigatingFQDNs(false);
    }
  };

  const handleOpenUniqueSubdomainsModal = () => setShowUniqueSubdomainsModal(true);
  const handleOpenConfigureHttpxModal = () => setShowConfigureHttpxModal(true);
  const handleCloseConfigureHttpxModal = () => setShowConfigureHttpxModal(false);
  // Answers whether the server stored it.
  const handleSaveHttpxConfig = async (config) => {
    if (!activeTarget?.id) return false;
    try {
      const response = await fetch(`/api/httpx-config/${activeTarget.id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(config),
      });
      if (!response.ok) return false;
    } catch (err) {
      console.error('Error saving httpx config to server:', err);
      return false;
    }
    if (activeTargetRef.current?.id === activeTarget.id) setHttpxScanConfig(config);
    return true;
  };

  const loadHttpxConfig = async () => {
    if (!activeTarget?.id) return;
    // Cleared first: the last target's headers must never be sent to this one.
    setHttpxScanConfig(null);
    try {
      const response = await targetFetch(`/api/httpx-config/${activeTarget.id}`);
      if (response.ok) {
        const config = await response.json();
        if (activeTargetRef.current?.id === activeTarget.id) {
          setHttpxScanConfig(config && Object.keys(config).length > 0 ? config : null);
        }
      }
    } catch (err) {
      console.error('Error loading httpx config:', err);
    }
  };

  const handleOpenCeWLResultsModal = () => setShowCeWLResultsModal(true);
  const handleCloseCeWLResultsModal = () => setShowCeWLResultsModal(false);

  const handleCloseGoSpiderResultsModal = () => setShowGoSpiderResultsModal(false);
  const handleOpenGoSpiderResultsModal = () => setShowGoSpiderResultsModal(true);

  const handleCloseSubdomainizerResultsModal = () => setShowSubdomainizerResultsModal(false);
  const handleOpenSubdomainizerResultsModal = () => setShowSubdomainizerResultsModal(true);

  // Add this useEffect with the other useEffects
  useEffect(() => {
    if (activeTarget) {
      monitorGoSpiderScanStatus(
        activeTarget,
        setGoSpiderScans,
        setMostRecentGoSpiderScan,
        setIsGoSpiderScanning,
        setMostRecentGoSpiderScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorSubdomainizerScanStatus(
        activeTarget,
        setSubdomainizerScans,
        setMostRecentSubdomainizerScan,
        setIsSubdomainizerScanning,
        setMostRecentSubdomainizerScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorCTLCompanyScanStatus(
        activeTarget,
        setCTLCompanyScans,
        setMostRecentCTLCompanyScan,
        setIsCTLCompanyScanning,
        setMostRecentCTLCompanyScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorCloudEnumScanStatus(
        activeTarget,
        setCloudEnumScans,
        setMostRecentCloudEnumScan,
        setIsCloudEnumScanning,
        setMostRecentCloudEnumScanStatus
      );
    }
  }, [activeTarget]);

  // G1.8: removed a duplicate Metabigor company monitor effect here - it was identical to the
  // one in the main monitor cluster above and doubled Metabigor polling on every target switch.

  const startNucleiScreenshotScan = () => {
    return initiateNucleiScreenshotScan(
      activeTarget,
      monitorNucleiScreenshotScanStatus,
      setIsNucleiScreenshotScanning,
      setNucleiScreenshotScans,
      setMostRecentNucleiScreenshotScanStatus,
      setMostRecentNucleiScreenshotScan
    );
  };

  useEffect(() => {
    if (activeTarget) {
      monitorNucleiScreenshotScanStatus(
        activeTarget,
        setNucleiScreenshotScans,
        setMostRecentNucleiScreenshotScan,
        setIsNucleiScreenshotScanning,
        setMostRecentNucleiScreenshotScanStatus
      );
    }
  }, [activeTarget]);

  const startMetaDataScan = async () => {
    console.log('[DEBUG] startMetaDataScan called');
    console.log('[DEBUG] isMetaDataScanning:', isMetaDataScanning);
    console.log('[DEBUG] mostRecentMetaDataScanStatus:', mostRecentMetaDataScanStatus);
    console.log('[DEBUG] mostRecentMetaDataScan:', mostRecentMetaDataScan);
    
    if (isMetaDataScanning || mostRecentMetaDataScanStatus === "pending" || mostRecentMetaDataScanStatus === "running") {
      console.log('[DEBUG] Scan is running, attempting to cancel...');
      if (mostRecentMetaDataScan && mostRecentMetaDataScan.scan_id) {
        console.log('[DEBUG] Cancelling metadata scan with ID:', mostRecentMetaDataScan.scan_id);
        const result = await cancelMetaDataScan(mostRecentMetaDataScan.scan_id);
        console.log('[DEBUG] Cancel result:', result);
        if (result.success) {
          console.log('[DEBUG] Metadata scan cancellation requested successfully');
          monitorMetaDataScanStatus(
            activeTarget,
            setMetaDataScans,
            setMostRecentMetaDataScan,
            setIsMetaDataScanning,
            setMostRecentMetaDataScanStatus
          );
        } else {
          console.error('[DEBUG] Failed to cancel metadata scan:', result.error);
        }
      } else {
        console.log('[DEBUG] No scan_id available in mostRecentMetaDataScan');
      }
      return;
    }

    console.log('[DEBUG] Starting new metadata scan...');

    const config = activeTarget ? metaDataScanConfigs[activeTarget.id] : null;
    return initiateMetaDataScan(
      activeTarget,
      monitorMetaDataScanStatus,
      setIsMetaDataScanning,
      setMetaDataScans,
      setMostRecentMetaDataScanStatus,
      setMostRecentMetaDataScan,
      null,
      config
    );
  };

  useEffect(() => {
    if (activeTarget) {
      monitorMetaDataScanStatus(
        activeTarget,
        setMetaDataScans,
        setMostRecentMetaDataScan,
        setIsMetaDataScanning,
        setMostRecentMetaDataScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget && activeTarget.id) {
      monitorInvestigateScanStatus(
        activeTarget,
        setInvestigateScans,
        setMostRecentInvestigateScan,
        setIsInvestigateScanning,
        setMostRecentInvestigateScanStatus
      );
    }
  }, [activeTarget]);

  const handleOpenMetaDataModal = () => {
    // G1.7: target-urls are loaded by metaDataQuery (projection 'meta' - no screenshot/body),
    // enabled on open. Cancel-on-switch + caching are handled by react-query.
    setShowMetaDataModal(true);
  };

  const handleOpenROIReport = () => {
    // G1.7: target-urls are loaded by roiReportQuery (projection 'no-screenshot' - keeps the
    // HTTP body for client-side scoring, drops base64 screenshots), enabled on open.
    setShowROIReport(true);
  };

  const handleCloseROIReport = () => {
    setShowROIReport(false);
  };

  const handleOpenSettingsModal = (tab) => {
    if (typeof tab === 'string' && tab) {
      setSettingsModalInitialTab(tab);
    }
    setShowSettingsModal(true);
  };

  const handleOpenTools = () => {
    navigate('#/tools');
  };

  // Sent from a results window, which has to close: Tools is the page behind it.
  const handleOpenToolsWithUrls = (urls) => {
    setToolsInitialUrls(Array.isArray(urls) ? urls.join('\n') : urls);
    handleCloseHttpxResultsModal();
    handleCloseLiveWebServersResultsModal();
    navigate('#/tools');
  };

  const handleOpenExportModal = (initialIds = null) => {
    setExportInitialSelectedIds(Array.isArray(initialIds) ? initialIds : null);
    setShowExportModal(true);
  };

  const handleOpenImportModal = () => {
    setShowImportModal(true);
  };

  const handleCloseImportModal = () => {
    setShowImportModal(false);
  };

  const openConfigUpload = (fileType = 'burp') => {
    setConfigUploadFileType(fileType);
    setShowConfigUploadModal(true);
  };

  const handleCloseConfigUploadModal = () => {
    setShowConfigUploadModal(false);
  };

  const handleCloseAPIIntegrationModal = () => {
    setShowAPIIntegrationModal(false);
  };

  const handleImportSuccess = async (result) => {
    await fetchScopeTargets();
  };

  const handleConfigUploadSuccess = async (result) => {
    await fetchScopeTargets();
  };

  const handleAPIIntegrationSuccess = async (result) => {
    await fetchScopeTargets();
  };

  const handleOpenSettingsApiKeys = () => {
    setSettingsModalInitialTab('api-keys');
    setShowSettingsModal(true);
  };

  const fetchAutoScanState = async (targetId) => {
    if (!targetId) return;
    
    try {
      const response = await targetFetch(
        `/api/api/auto-scan-state/${targetId}`
      );
      
      if (response.ok) {
        const data = await response.json();
        setAutoScanCurrentStep(data.current_step || AUTO_SCAN_STEPS.IDLE);
        setAutoScanTargetId(targetId);
      }
    } catch (error) {
      console.error('Error fetching auto scan state:', error);
    }
  };

  // Fetch auto scan state whenever the active target changes
  useEffect(() => {
    if (activeTarget && activeTarget.id) {
      fetchAutoScanState(activeTarget.id);
    }
  }, [activeTarget]);

  const handleOpenAutoScanHistoryModal = async () => {
    if (!activeTarget || !activeTarget.id) return;
    try {
      const response = await targetFetch(
        `/api/api/auto-scan/sessions?target_id=${activeTarget.id}`
      );
      if (response.ok) {
        const rawData = await response.json();
        
        // Process and format the data for display
        const formattedData = Array.isArray(rawData) ? rawData.map(session => {
          // Format start time
          const startTime = new Date(session.started_at);
          const formattedStartTime = startTime.toLocaleString();
          
          // Format end time if available
          let formattedEndTime = "";
          let durationStr = "";
          
          if (session.ended_at) {
            const endTime = new Date(session.ended_at);
            formattedEndTime = endTime.toLocaleString();
            
            // Calculate duration
            const durationMs = endTime - startTime;
            const durationMins = Math.floor(durationMs / 60000);
            const durationSecs = Math.floor((durationMs % 60000) / 1000);
            durationStr = `${durationMins}m ${durationSecs < 10 ? '0' : ''}${durationSecs}s`;
          }
          
          // Parse config snapshot from the session
          let config = {};
          try {
            if (session.config_snapshot) {
              if (typeof session.config_snapshot === 'string') {
                config = JSON.parse(session.config_snapshot);
              } else {
                config = session.config_snapshot;
              }
            }
          } catch (e) {
            console.error("Error parsing config snapshot:", e);
            config = {};
          }
          
          return {
            session_id: session.id,
            start_time: formattedStartTime,
            end_time: formattedEndTime,
            duration: durationStr,
            status: session.status || "running",
            final_consolidated_subdomains: session.final_consolidated_subdomains || 0,
            final_live_web_servers: session.final_live_web_servers || 0,
            config: {
              amass: config.amass !== false,
              sublist3r: config.sublist3r !== false,
              assetfinder: config.assetfinder !== false,
              gau: config.gau !== false,
              ctl: config.ctl !== false,
              subfinder: config.subfinder !== false,
              consolidate_round1: config.consolidate_httpx_round1 !== false,
              httpx_round1: config.consolidate_httpx_round1 !== false,
              shuffledns: config.shuffledns !== false,
              cewl: config.cewl !== false,
              consolidate_round2: config.consolidate_httpx_round2 !== false,
              httpx_round2: config.consolidate_httpx_round2 !== false,
              gospider: config.gospider !== false,
              subdomainizer: config.subdomainizer !== false,
              consolidate_round3: config.consolidate_httpx_round3 !== false,
              httpx_round3: config.consolidate_httpx_round3 !== false,
              metadata: (config.metadata !== false) || (config.nuclei_screenshot !== false),
              nuclei_screenshot: (config.metadata !== false) || (config.nuclei_screenshot !== false)
            }
          };
        }) : [];
        
        setAutoScanSessions(formattedData);
        
        // The config_snapshot is stored in the database during auto scan session creation
        // and allows us to display which tools were enabled for each historical scan
        console.log('[Auto Scan History] Loaded session data with tool configuration information');
      } else {
        setAutoScanSessions([]);
      }
    } catch (error) {
      console.error("Error fetching auto scan sessions:", error);
      setAutoScanSessions([]);
    }
    setShowAutoScanHistoryModal(true);
  };

  const handleCloseAutoScanHistoryModal = () => setShowAutoScanHistoryModal(false);

  startAutoScanRef.current = startAutoScan;
  openAutoScanHistoryRef.current = handleOpenAutoScanHistoryModal;

  const selectTarget = async (target, sectionHash = null) => {
    if (!target) return;
    const wf = workflowForTargetType(target.type);
    const withTarget = (rawHash) => {
      const parsed = parseHashRoute(rawHash);
      if (parsed.view === 'workspace' && parsed.workflow) {
        return serializeHashRoute({ ...parsed, targetId: target.id });
      }
      return serializeHashRoute({
        view: 'workspace',
        workflow: wf,
        sectionId: resolveRememberedSection(wf, target.id),
        targetId: target.id,
      });
    };
    if (activeTarget?.id === target.id) {
      navigate(sectionHash ? withTarget(sectionHash) : (lastWorkspaceHash.current || withTarget(`#/${wf}/overview`)));
      return;
    }
    userTargetSwitchRef.current = true;
    linkedSectionHashRef.current = sectionHash;
    if (route.view !== 'workspace') {
      navigate(withTarget(sectionHash || `#/${wf}/${resolveRememberedSection(wf, target.id)}`));
    }
    await handleActiveSelect(target);
  };

  // Pages that do not depend on a target: title and scroll position once per visit.
  useEffect(() => {
    if (!PAGE_TITLES[route.view]) return;
    document.title = `${PAGE_TITLES[route.view]} \u00b7 Ars0n Framework`;
    if (typeof window.scrollTo === 'function') window.scrollTo(0, 0);
  }, [route.view]);

  // Clear cached rail child lists when activeTarget switches.
  useEffect(() => {
    setChildTargetsBySection({});
  }, [activeTarget?.id]);

  // Keep hash route aligned with targets/active target, remember section, scroll top, focus h1, set title (1.5.2, 1.5.5).
  useEffect(() => {
    if (!targetsLoaded || targetsLoadError) return;
    if (route.view === 'targets') {
      document.title = 'Scope targets \u00b7 Ars0n Framework';
      if (typeof window.scrollTo === 'function') {
        window.scrollTo(0, 0);
      }
      return;
    }
    if (scopeTargets.length === 0) {
      prevActiveTargetIdRef.current = null;
      if (!PAGE_TITLES[route.view]) document.title = 'Ars0n Framework';
      if (route.view === 'workspace' && window.location.hash && window.location.hash !== '#/') {
        replace('#/');
      }
      return;
    }
    if (!activeTarget) return;

    const wf = workflowForTargetType(activeTarget.type);
    const prevId = prevActiveTargetIdRef.current;
    const targetChanged = prevId !== null && prevId !== activeTarget.id;

    // Support browser Back/Forward and direct ?t=<id> links: switch active target to match hash.
    if (
      route.view === 'workspace' &&
      route.targetId &&
      route.targetId !== activeTarget.id &&
      !targetChanged &&
      !userTargetSwitchRef.current
    ) {
      const targetFromHash = scopeTargets.find((t) => t.id === route.targetId);
      if (targetFromHash) {
        if (routeDrivenTargetRef.current !== targetFromHash.id) {
          routeDrivenTargetRef.current = targetFromHash.id;
          handleActiveSelect(targetFromHash);
        }
        return;
      }
      // Unknown or inaccessible target id in hash: fall back to active target via replace.
      const fallbackSec = resolveRememberedSection(wf, activeTarget.id);
      replace(serializeHashRoute({ view: 'workspace', workflow: wf, sectionId: fallbackSec, targetId: activeTarget.id }));
      return;
    }

    if (prevId === null) {
      prevActiveTargetIdRef.current = activeTarget.id;
    } else if (targetChanged) {
      prevActiveTargetIdRef.current = activeTarget.id;
      const wasRouteDriven = routeDrivenTargetRef.current === activeTarget.id;
      routeDrivenTargetRef.current = null;
      const linked = parseHashRoute(linkedSectionHashRef.current);
      linkedSectionHashRef.current = null;
      const isUserSwitch = userTargetSwitchRef.current;
      userTargetSwitchRef.current = false;

      const nextSection = wasRouteDriven && route.workflow === wf && isValidSectionId(wf, route.sectionId)
        ? route.sectionId
        : linked.workflow === wf && isValidSectionId(wf, linked.sectionId)
          ? linked.sectionId
          : resolveRememberedSection(wf, activeTarget.id);
      const nextHash = serializeHashRoute({
        view: 'workspace',
        workflow: wf,
        sectionId: nextSection,
        targetId: activeTarget.id,
      });

      if (PAGE_TITLES[route.view]) {
        lastWorkspaceHash.current = nextHash;
        return;
      }
      if (!wasRouteDriven && serializeHashRoute(route) !== nextHash) {
        if (isUserSwitch) {
          navigate(nextHash);
        } else {
          replace(nextHash);
        }
        return;
      }
    }

    if (route.view !== 'workspace') return;

    if (route.workflow !== wf) {
      const remembered = resolveRememberedSection(wf, activeTarget.id);
      replace(serializeHashRoute({ view: 'workspace', workflow: wf, sectionId: remembered, targetId: activeTarget.id }));
      return;
    }

    const secId = route.sectionId || 'overview';
    const isOffInCustomWf =
      secId !== 'overview' &&
      activeWorkflowDef &&
      activeWorkflowDef.workflow === wf &&
      !activeWorkflowDef.sections.some((s) => s.id === secId);
    if (!isValidSectionId(wf, secId) || isOffInCustomWf) {
      replace(serializeHashRoute({ view: 'workspace', workflow: wf, sectionId: 'overview', targetId: activeTarget.id }));
      return;
    }

    // Old bookmarks without ?t=<id> keep working and pick up ?t= via replace without adding history.
    if (!route.targetId) {
      replace(serializeHashRoute({ view: 'workspace', workflow: wf, sectionId: secId, targetId: activeTarget.id }));
      return;
    }

    writeLastSection(activeTarget.id, secId);
    const sec = secId === 'overview' ? null : getSection(wf, secId);
    const titlePrefix = sec ? sec.title : 'Overview';
    document.title = `${titlePrefix} \u00b7 ${activeTarget.scope_target} \u00b7 Ars0n Framework`;

    if (typeof window.scrollTo === 'function') {
      window.scrollTo(0, 0);
    }
    if (navReasonRef.current !== 'initial' && navReasonRef.current !== 'replace') {
      const focusHeading = () => {
        const activeEl = document.activeElement;
        if (activeEl && activeEl.closest?.('[role="dialog"], [role="menu"]')) return;
        const h1 = document.getElementById('af-section-title');
        if (h1 && typeof h1.focus === 'function') {
          h1.focus({ preventScroll: true });
        }
      };
      if (typeof window.requestAnimationFrame === 'function') {
        const rafId = window.requestAnimationFrame(focusHeading);
        return () => window.cancelAnimationFrame?.(rafId);
      }
      focusHeading();
    }
  }, [
    targetsLoaded,
    targetsLoadError,
    scopeTargets,
    activeTarget,
    activeWorkflowDef,
    route.view,
    route.workflow,
    route.sectionId,
    route.targetId,
    navigate,
    replace,
    lastWorkspaceHash,
    navReasonRef,
  ]);

  const handleCloseReverseWhoisResultsModal = () => setShowReverseWhoisResultsModal(false);
  const handleOpenReverseWhoisResultsModal = () => setShowReverseWhoisResultsModal(true);

  const handleCloseReverseWhoisManualModal = () => setShowReverseWhoisManualModal(false);
  const handleOpenReverseWhoisManualModal = () => setShowReverseWhoisManualModal(true);

  const startReverseWhoisManualScan = () => {
    setShowReverseWhoisManualModal(true);
  };

  const handleReverseWhoisDomainAdd = async (domain) => {
    if (!activeTarget) {
      setReverseWhoisError('No active target selected');
      return;
    }

    // Check if domain already exists in the current list
    const domainExists = reverseWhoisDomains.some(existingDomain => 
      existingDomain.domain.toLowerCase() === domain.toLowerCase()
    );

    if (domainExists) {
      setReverseWhoisError(`Domain "${domain}" already exists in the list`);
      return;
    }

    try {
      const response = await targetFetch(`/api/api/reverse-whois-domains`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          scope_target_id: activeTarget.id,
          domain: domain,
        }),
      });

      if (!response.ok) {
        const errorData = await response.json();
        throw new Error(errorData.message || 'Failed to add domain');
      }

      // Refresh the domains list
      await fetchReverseWhoisDomains();
      setReverseWhoisError('');
      setToastTitle('Success');
      setToastMessage('Domain added successfully');
      setShowToast(true);
      setTimeout(() => setShowToast(false), 3000);
    } catch (error) {
      console.error('Error adding domain:', error);
      setReverseWhoisError(error.message || 'Failed to add domain');
    }
  };

  const fetchReverseWhoisDomains = async () => {
    if (!activeTarget) return;

    try {
      const response = await targetFetch(
        `/api/api/reverse-whois-domains/${activeTarget.id}`
      );
      if (response.ok) {
        const domains = await response.json();
        setReverseWhoisDomains(domains);
      }
    } catch (error) {
      console.error('Error fetching reverse whois domains:', error);
    }
  };

  const deleteReverseWhoisDomain = async (domainId) => {
    try {
      const response = await targetFetch(
        `/api/api/reverse-whois-domains/${domainId}`,
        { method: 'DELETE' }
      );

      if (!response.ok) {
        throw new Error('Failed to delete domain');
      }

      // Refresh the domains list
      await fetchReverseWhoisDomains();
      setToastTitle('Success');
      setToastMessage('Domain deleted successfully');
      setShowToast(true);
      setTimeout(() => setShowToast(false), 3000);
    } catch (error) {
      console.error('Error deleting domain:', error);
      setReverseWhoisError('Failed to delete domain');
    }
  };

  const startSecurityTrailsCompanyScan = () => {
    return initiateSecurityTrailsCompanyScan(
      activeTarget,
      monitorSecurityTrailsCompanyScanStatus,
      setIsSecurityTrailsCompanyScanning,
      setSecurityTrailsCompanyScans,
      setMostRecentSecurityTrailsCompanyScanStatus,
      setMostRecentSecurityTrailsCompanyScan
    );
  };

  useEffect(() => {
    if (activeTarget) {
      const fetchSecurityTrailsCompanyScans = async () => {
        try {
          const response = await targetFetch(
            `/api/scopetarget/${activeTarget.id}/scans/securitytrails-company`
          );
          if (!response.ok) {
            throw new Error('Failed to fetch SecurityTrails Company scans');
          }
          const scans = await response.json();
          if (Array.isArray(scans)) {
            setSecurityTrailsCompanyScans(scans);
            if (scans.length > 0) {
              const mostRecentScan = scans.reduce((latest, scan) => {
                const scanDate = new Date(scan.created_at);
                return scanDate > new Date(latest.created_at) ? scan : latest;
              }, scans[0]);
              setMostRecentSecurityTrailsCompanyScan(mostRecentScan);
              setMostRecentSecurityTrailsCompanyScanStatus(mostRecentScan.status);
            }
          }
        } catch (error) {
          console.error('[SECURITYTRAILS-COMPANY] Error fetching scans:', error);
        }
      };
      fetchSecurityTrailsCompanyScans();
    }
  }, [activeTarget]);

  useEffect(() => {
    const checkAllApiKeys = async () => {
      try {
        const response = await fetch(
          `/api/api/api-keys`
        );
        if (!response.ok) {
          throw new Error('Failed to fetch API keys');
        }
        const data = await response.json();
        
        // Check SecurityTrails API key based on localStorage selection
        const selectedSecurityTrailsKey = localStorage.getItem('selectedApiKey_SecurityTrails');
        const hasSecurityTrailsKey = selectedSecurityTrailsKey && 
          Array.isArray(data) && 
          data.some(key => 
            key.tool_name === 'SecurityTrails' && 
            key.api_key_name === selectedSecurityTrailsKey &&
            key.key_values?.api_key?.trim() !== ''
          );
        setHasSecurityTrailsApiKey(hasSecurityTrailsKey);
        
        // Check GitHub API key based on localStorage selection
        const selectedGitHubKey = localStorage.getItem('selectedApiKey_GitHub');
        const hasGitHubKey = selectedGitHubKey && 
          Array.isArray(data) && 
          data.some(key => 
            key.tool_name === 'GitHub' && 
            key.api_key_name === selectedGitHubKey &&
            key.key_values?.api_key?.trim() !== ''
          );
        setHasGitHubApiKey(hasGitHubKey);
        
        // Check Censys API key based on localStorage selection
        const selectedCensysKey = localStorage.getItem('selectedApiKey_Censys');
        const hasCensysKey = selectedCensysKey && 
          Array.isArray(data) && 
          data.some(key => 
            key.tool_name === 'Censys' && 
            key.api_key_name === selectedCensysKey &&
            key.key_values?.app_id?.trim() !== '' && 
            key.key_values?.app_secret?.trim() !== ''
          );
        setHasCensysApiKey(hasCensysKey);
        
        // Check Shodan API key based on localStorage selection
        const selectedShodanKey = localStorage.getItem('selectedApiKey_Shodan');
        const hasShodanKey = selectedShodanKey && 
          Array.isArray(data) && 
          data.some(key => 
            key.tool_name === 'Shodan' && 
            key.api_key_name === selectedShodanKey &&
            key.key_values?.api_key?.trim() !== ''
          );
        setHasShodanApiKey(hasShodanKey);
      } catch (error) {
        console.error('[API-KEYS] Error checking API keys on mount:', error);
        setHasSecurityTrailsApiKey(false);
        setHasGitHubApiKey(false);
        setHasCensysApiKey(false);
        setHasShodanApiKey(false);
      }
    };
    checkAllApiKeys();
  }, []);

  const handleApiKeySelected = (hasKey, toolName) => {
    if (toolName === 'securitytrails') {
      setHasSecurityTrailsApiKey(hasKey);
    } else if (toolName === 'github') {
      setHasGitHubApiKey(hasKey);
    } else if (toolName === 'censys') {
      setHasCensysApiKey(hasKey);
    } else if (toolName === 'shodan') {
      setHasShodanApiKey(hasKey);
    }
  };

  const handleApiKeyDeleted = async () => {
    // Re-check all API keys when one is deleted
    try {
      const response = await fetch(
        `/api/api/api-keys`
      );
      if (!response.ok) {
        throw new Error('Failed to fetch API keys');
      }
      const data = await response.json();
      
      // Check SecurityTrails API key based on localStorage selection
      const selectedSecurityTrailsKey = localStorage.getItem('selectedApiKey_SecurityTrails');
      const hasSecurityTrailsKey = selectedSecurityTrailsKey && 
        Array.isArray(data) && 
        data.some(key => 
          key.tool_name === 'SecurityTrails' && 
          key.api_key_name === selectedSecurityTrailsKey &&
          key.key_values?.api_key?.trim() !== ''
        );
      
      // If the selected key no longer exists, remove it from localStorage
      if (selectedSecurityTrailsKey && !hasSecurityTrailsKey) {
        localStorage.removeItem('selectedApiKey_SecurityTrails');
      }
      setHasSecurityTrailsApiKey(hasSecurityTrailsKey);
      
      // Check GitHub API key based on localStorage selection
      const selectedGitHubKey = localStorage.getItem('selectedApiKey_GitHub');
      const hasGitHubKey = selectedGitHubKey && 
        Array.isArray(data) && 
        data.some(key => 
          key.tool_name === 'GitHub' && 
          key.api_key_name === selectedGitHubKey &&
          key.key_values?.api_key?.trim() !== ''
        );
      
      // If the selected key no longer exists, remove it from localStorage
      if (selectedGitHubKey && !hasGitHubKey) {
        localStorage.removeItem('selectedApiKey_GitHub');
      }
      setHasGitHubApiKey(hasGitHubKey);
      
      // Check Censys API key based on localStorage selection
      const selectedCensysKey = localStorage.getItem('selectedApiKey_Censys');
      const hasCensysKey = selectedCensysKey && 
        Array.isArray(data) && 
        data.some(key => 
          key.tool_name === 'Censys' && 
          key.api_key_name === selectedCensysKey &&
          key.key_values?.app_id?.trim() !== '' && 
          key.key_values?.app_secret?.trim() !== ''
        );
      
      // If the selected key no longer exists, remove it from localStorage
      if (selectedCensysKey && !hasCensysKey) {
        localStorage.removeItem('selectedApiKey_Censys');
      }
      setHasCensysApiKey(hasCensysKey);
      
      // Check Shodan API key based on localStorage selection
      const selectedShodanKey = localStorage.getItem('selectedApiKey_Shodan');
      const hasShodanKey = selectedShodanKey && 
        Array.isArray(data) && 
        data.some(key => 
          key.tool_name === 'Shodan' && 
          key.api_key_name === selectedShodanKey &&
          key.key_values?.api_key?.trim() !== ''
        );
      
      // If the selected key no longer exists, remove it from localStorage
      if (selectedShodanKey && !hasShodanKey) {
        localStorage.removeItem('selectedApiKey_Shodan');
      }
      setHasShodanApiKey(hasShodanKey);
    } catch (error) {
      console.error('[API-KEYS] Error checking API keys after deletion:', error);
      setHasSecurityTrailsApiKey(false);
      setHasGitHubApiKey(false);
      setHasCensysApiKey(false);
      setHasShodanApiKey(false);
    }
  };

  useEffect(() => {
    if (activeTarget) {
      const fetchCensysCompanyScans = async () => {
        try {
          const response = await targetFetch(
            `/api/scopetarget/${activeTarget.id}/scans/censys-company`
          );
          if (!response.ok) {
            throw new Error('Failed to fetch Censys Company scans');
          }
          const scans = await response.json();
          if (Array.isArray(scans)) {
            setCensysCompanyScans(scans);
            if (scans.length > 0) {
              const mostRecentScan = scans.reduce((latest, scan) => {
                const scanDate = new Date(scan.created_at);
                return scanDate > new Date(latest.created_at) ? scan : latest;
              }, scans[0]);
              setMostRecentCensysCompanyScan(mostRecentScan);
              setMostRecentCensysCompanyScanStatus(mostRecentScan.status);
            }
          }
        } catch (error) {
          console.error('[CENSYS-COMPANY] Error fetching scans:', error);
        }
      };
      fetchCensysCompanyScans();
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      const fetchShodanCompanyScans = async () => {
        try {
          const response = await targetFetch(
            `/api/scopetarget/${activeTarget.id}/scans/shodan-company`
          );
          if (!response.ok) {
            throw new Error('Failed to fetch Shodan Company scans');
          }
          const scans = await response.json();
          if (Array.isArray(scans)) {
            setShodanCompanyScans(scans);
            if (scans.length > 0) {
              const mostRecentScan = scans.reduce((latest, scan) => {
                const scanDate = new Date(scan.created_at);
                return scanDate > new Date(latest.created_at) ? scan : latest;
              }, scans[0]);
              setMostRecentShodanCompanyScan(mostRecentScan);
              setMostRecentShodanCompanyScanStatus(mostRecentScan.status);
            }
          }
        } catch (error) {
          console.error('[SHODAN-COMPANY] Error fetching scans:', error);
        }
      };
      fetchShodanCompanyScans();
    }
  }, [activeTarget]);

  // Amass Enum Company scans useEffect
  useEffect(() => {
    // Immediately reset counts when target changes to prevent showing stale data
    setAmassEnumScannedDomainsCount(0);
    setAmassEnumCompanyCloudDomains([]);
    setMostRecentAmassEnumCompanyScan(null);
    setMostRecentAmassEnumCompanyScanStatus(null);
    
    if (activeTarget && !isAmassEnumCompanyScanning) { // Only fetch when not actively scanning
      const fetchAmassEnumCompanyScans = async () => {
        try {
          const response = await targetFetch(
            `/api/scopetarget/${activeTarget.id}/scans/amass-enum-company`
          );
          if (!response.ok) {
            throw new Error('Failed to fetch Amass Enum Company scans');
          }
          const scans = await response.json();
          if (Array.isArray(scans)) {
            setAmassEnumCompanyScans(scans);
            if (scans.length > 0) {
              const mostRecentScan = scans.reduce((latest, scan) => {
                const scanDate = new Date(scan.created_at);
                return scanDate > new Date(latest.created_at) ? scan : latest;
              }, scans[0]);
              setMostRecentAmassEnumCompanyScan(mostRecentScan);
              setMostRecentAmassEnumCompanyScanStatus(mostRecentScan.status);
              if (isLiveScanOf(activeTarget, mostRecentScan)) {
                setIsAmassEnumCompanyScanning(true);
                monitorAmassEnumCompanyScanStatus(mostRecentScan.scan_id, setIsAmassEnumCompanyScanning, setAmassEnumCompanyScans, setMostRecentAmassEnumCompanyScan, setMostRecentAmassEnumCompanyScanStatus, setAmassEnumCompanyCloudDomains, activeTarget);
              }
              
              // Fetch raw results to get actual scanned domains count
              if (mostRecentScan.scan_id) {
                const rawResultsResponse = await targetFetch(
                  `/api/amass-enum-company/${mostRecentScan.scan_id}/raw-results`
                );
                if (rawResultsResponse.ok) {
                  const rawResults = await rawResultsResponse.json();
                  // Count unique domains from raw results, not total number of results
                  const uniqueDomains = rawResults ? [...new Set(rawResults.map(result => result.domain))].length : 0;
                  setAmassEnumScannedDomainsCount(uniqueDomains);
                } else {
                  setAmassEnumScannedDomainsCount(0);
                }

                // Fetch cloud domains for the main card display
                const cloudDomainsResponse = await targetFetch(
                  `/api/amass-enum-company/${mostRecentScan.scan_id}/cloud-domains`
                );
                if (cloudDomainsResponse.ok) {
                  const cloudDomains = await cloudDomainsResponse.json();
                  setAmassEnumCompanyCloudDomains(cloudDomains || []);
                } else {
                  setAmassEnumCompanyCloudDomains([]);
                }
              }
            }
          }
        } catch (error) {
          console.error('[AMASS-ENUM-COMPANY] Error fetching scans:', error);
          setAmassEnumScannedDomainsCount(0);
          setAmassEnumCompanyCloudDomains([]);
        }
      };
      fetchAmassEnumCompanyScans();
    }
  }, [activeTarget, isAmassEnumCompanyScanning]); // Add isAmassEnumCompanyScanning dependency

  // DNSx Company scans useEffect  
  useEffect(() => {
    // Immediately reset counts when target changes to prevent showing stale data
    setDnsxScannedDomainsCount(0);
    setDnsxCompanyDnsRecords([]);
    setMostRecentDNSxCompanyScan(null);
    setMostRecentDNSxCompanyScanStatus(null);
    
    if (activeTarget) {
      const fetchDNSxCompanyScans = async () => {
        try {
          const response = await targetFetch(
            `/api/scopetarget/${activeTarget.id}/scans/dnsx-company`
          );
          if (!response.ok) {
            throw new Error('Failed to fetch DNSx Company scans');
          }
          const scans = await response.json();
          if (Array.isArray(scans)) {
            setDnsxCompanyScans(scans);
            if (scans.length > 0) {
              // API returns scans in descending order (newest first), so just use the first one
              const mostRecentScan = scans[0];
              setMostRecentDNSxCompanyScan(mostRecentScan);
              setMostRecentDNSxCompanyScanStatus(mostRecentScan.status);
              if (isLiveScanOf(activeTarget, mostRecentScan)) {
                setIsDNSxCompanyScanning(true);
                monitorDNSxCompanyScanStatus(mostRecentScan.scan_id, setIsDNSxCompanyScanning, setDnsxCompanyScans, setMostRecentDNSxCompanyScan, setMostRecentDNSxCompanyScanStatus, setDnsxCompanyDnsRecords);
              }
              
              // Fetch raw results to get actual scanned domains count
              if (mostRecentScan.scan_id) {
                // Get the actual number of root domains that were scanned from the scan configuration
                // instead of counting discovered DNS records from raw results
                if (mostRecentScan.domains && Array.isArray(mostRecentScan.domains)) {
                  setDnsxScannedDomainsCount(mostRecentScan.domains.length);
                } else {
                  setDnsxScannedDomainsCount(0);
                }

                // Fetch DNS records for the main card display
                const dnsRecordsResponse = await targetFetch(
                  `/api/dnsx-company/${mostRecentScan.scan_id}/dns-records`
                );
                if (dnsRecordsResponse.ok) {
                  const dnsRecords = await dnsRecordsResponse.json();
                  setDnsxCompanyDnsRecords(dnsRecords || []);
                } else {
                  setDnsxCompanyDnsRecords([]);
                }
              }
            }
          }
        } catch (error) {
          console.error('[DNSX-COMPANY] Error fetching scans:', error);
          setDnsxScannedDomainsCount(0);
          setDnsxCompanyDnsRecords([]);
        }
      };
      fetchDNSxCompanyScans();
    }
  }, [activeTarget]);

  // URL Workflow scans useEffect hooks
  useEffect(() => {
    if (activeTarget && activeTarget.type === 'URL') {
      monitorKatanaURLScanStatus(
        activeTarget,
        setKatanaURLScans,
        setMostRecentKatanaURLScan,
        setIsKatanaURLScanning,
        setMostRecentKatanaURLScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget && activeTarget.type === 'URL') {
      monitorLinkFinderURLScanStatus(
        activeTarget,
        setLinkFinderURLScans,
        setMostRecentLinkFinderURLScan,
        setIsLinkFinderURLScanning,
        setMostRecentLinkFinderURLScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget && activeTarget.type === 'URL') {
      monitorWaybackURLsScanStatus(
        activeTarget,
        setWaybackURLsScans,
        setMostRecentWaybackURLsScan,
        setIsWaybackURLsScanning,
        setMostRecentWaybackURLsScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget && activeTarget.type === 'URL') {
      monitorGAUURLScanStatus(
        activeTarget,
        setGAUURLScans,
        setMostRecentGAUURLScan,
        setIsGAUURLScanning,
        setMostRecentGAUURLScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget && activeTarget.type === 'URL') {
      monitorGoSpiderURLScanStatus(
        activeTarget,
        setGoSpiderURLScans,
        setMostRecentGoSpiderURLScan,
        setIsGoSpiderURLScanning,
        setMostRecentGoSpiderURLScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget && activeTarget.type === 'URL') {
      monitorFFUFURLScanStatus(
        activeTarget,
        setFFUFURLScans,
        setMostRecentFFUFURLScan,
        setIsFFUFURLScanning,
        setMostRecentFFUFURLScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget && activeTarget.type === 'URL') {
      monitorWAFProbeScanStatus(
        activeTarget,
        setWAFProbeScans,
        setMostRecentWAFProbeScan,
        setIsWAFProbeScanning,
        setMostRecentWAFProbeScanStatus
      );
    }
  }, [activeTarget]);

  // Katana Company scans useEffect
  useEffect(() => {
    if (activeTarget) {
      const fetchKatanaCompanyScans = async () => {
        try {
          const response = await targetFetch(
            `/api/scopetarget/${activeTarget.id}/scans/katana-company`
          );
          if (!response.ok) {
            throw new Error('Failed to fetch Katana Company scans');
          }
          const scans = await response.json();
          if (Array.isArray(scans)) {
            setKatanaCompanyScans(scans);
            if (scans.length > 0) {
              const mostRecentScan = scans[0];
              setMostRecentKatanaCompanyScan(mostRecentScan);
              setMostRecentKatanaCompanyScanStatus(mostRecentScan.status);
              
              // Fetch accumulated cloud assets from the backend API
              try {
                const assetsResponse = await targetFetch(
                  `/api/katana-company/${mostRecentScan.scan_id}/cloud-assets`
                );
                if (assetsResponse.ok) {
                  const assets = await assetsResponse.json();
                  setKatanaCompanyCloudAssets(assets || []);
                } else {
                  console.error('[KATANA-COMPANY] Failed to fetch cloud assets');
                  setKatanaCompanyCloudAssets([]);
                }
              } catch (error) {
                console.error('[KATANA-COMPANY] Error fetching cloud assets:', error);
                setKatanaCompanyCloudAssets([]);
              }
            } else {
              setKatanaCompanyCloudAssets([]);
            }
          }
        } catch (error) {
          console.error('[KATANA-COMPANY] Error fetching scans:', error);
          setKatanaCompanyCloudAssets([]);
        }
      };
      fetchKatanaCompanyScans();
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      loadNucleiConfig();
      loadHttpxConfig();
      if (activeTarget.type === 'Wildcard') {
        loadWildcardNucleiConfig();
      }
    }
  }, [activeTarget]);

  // Reload Nuclei setup when attack-surface assets or httpx probe results change so a freshly
  // unlocked Nuclei step immediately has its targets without requiring a target switch.
  const companyAssetsTotal =
    (attackSurfaceASNsCount || 0) +
    (attackSurfaceNetworkRangesCount || 0) +
    (attackSurfaceIPAddressesCount || 0) +
    (attackSurfaceLiveWebServersCount || 0) +
    (attackSurfaceFQDNsCount || 0) +
    (attackSurfaceCloudAssetsCount || 0);

  useEffect(() => {
    if (!activeTarget || activeTarget.type !== 'Company') return;
    if (companyAssetsTotal > 0) {
      loadNucleiConfig();
    }
  }, [activeTarget?.id, companyAssetsTotal]);

  useEffect(() => {
    if (!activeTarget || activeTarget.type !== 'Wildcard') return;
    if (mostRecentHttpxScan?.status === 'success' || mostRecentHttpxScan?.status === 'completed') {
      loadWildcardNucleiConfig();
    }
  }, [activeTarget?.id, mostRecentHttpxScan?.scan_id, mostRecentHttpxScan?.status]);

  const startNucleiScan = () => {
    return initiateNucleiScan(
      activeTarget,
      monitorNucleiScanStatus,
      setIsNucleiScanning,
      setNucleiScans,
      setMostRecentNucleiScanStatus,
      setMostRecentNucleiScan,
      setActiveNucleiScan
    );
  };

  const startCensysCompanyScan = () => {
    return initiateCensysCompanyScan(
      activeTarget,
      monitorCensysCompanyScanStatus,
      setIsCensysCompanyScanning,
      setCensysCompanyScans,
      setMostRecentCensysCompanyScanStatus,
      setMostRecentCensysCompanyScan
    );
  };

  const startShodanCompanyScan = () => {
    return initiateShodanCompanyScan(
      activeTarget,
      monitorShodanCompanyScanStatus,
      setIsShodanCompanyScanning,
      setShodanCompanyScans,
      setMostRecentShodanCompanyScanStatus,
      setMostRecentShodanCompanyScan
    );
  };

  const startGitHubReconScan = () => {
    return initiateGitHubReconScan(
      activeTarget,
      monitorGitHubReconScanStatus,
      setIsGitHubReconScanning,
      setGitHubReconScans,
      setMostRecentGitHubReconScanStatus,
      setMostRecentGitHubReconScan
    );
  };

  const startKatanaURLScan = () => {
    return initiateKatanaURLScan(
      activeTarget,
      setIsKatanaURLScanning,
      setKatanaURLScans,
      setMostRecentKatanaURLScan,
      setMostRecentKatanaURLScanStatus
    );
  };

  const startLinkFinderURLScan = () => {
    return initiateLinkFinderURLScan(
      activeTarget,
      setIsLinkFinderURLScanning,
      setLinkFinderURLScans,
      setMostRecentLinkFinderURLScan,
      setMostRecentLinkFinderURLScanStatus
    );
  };

  const startWaybackURLsScan = () => {
    return initiateWaybackURLsScan(
      activeTarget,
      setIsWaybackURLsScanning,
      setWaybackURLsScans,
      setMostRecentWaybackURLsScan,
      setMostRecentWaybackURLsScanStatus
    );
  };

  const startGAUURLScan = () => {
    return initiateGAUURLScan(
      activeTarget,
      setIsGAUURLScanning,
      setGAUURLScans,
      setMostRecentGAUURLScan,
      setMostRecentGAUURLScanStatus
    );
  };

  const startGoSpiderURLScan = () => {
    return initiateGoSpiderURLScan(
      activeTarget,
      setIsGoSpiderURLScanning,
      setGoSpiderURLScans,
      setMostRecentGoSpiderURLScan,
      setMostRecentGoSpiderURLScanStatus
    );
  };

  const startFFUFURLScan = () => {
    return initiateFFUFURLScan(
      activeTarget,
      setIsFFUFURLScanning,
      setFFUFURLScans,
      setMostRecentFFUFURLScan,
      setMostRecentFFUFURLScanStatus
    );
  };

  // Reloaded whenever the target changes or the config is saved, so the card's "configured" number
  // reflects what the next run will actually do rather than what the last one did.
  const loadWAFProbeTargetCount = useCallback(async () => {
    if (!activeTarget?.id) { setWafProbeTargetCount(null); return; }
    try {
      const res = await targetFetch(`/api/waf-probe/config/${activeTarget.id}`);
      if (!res.ok) { setWafProbeTargetCount(0); return; }
      const cfg = await res.json();
      setWafProbeTargetCount((cfg?.targets || []).filter((t) => t && t.url).length);
    } catch (e) {
      // Null, not zero: "we could not read it" must not render as "none configured".
      setWafProbeTargetCount(null);
    }
  }, [activeTarget]);

  useEffect(() => { void loadWAFProbeTargetCount(); }, [loadWAFProbeTargetCount]);

  const startWAFProbeScan = (configOverride = null) => {
    setWafProbeRunError('');
    return initiateWAFProbeScan(
      activeTarget,
      setIsWAFProbeScanning,
      setWAFProbeScans,
      setMostRecentWAFProbeScan,
      setMostRecentWAFProbeScanStatus,
      configOverride,
      setWafProbeRunError
    );
  };

  // What the card shows at a glance. The ordering answers "can I start the next tool, and at what
  // rate", which is the only question this card exists to answer. Everything else is in the modal.
  //
  // The rate and its confidence are one fact, never two. "5 req/s" alone would let an assumed
  // default read as a measurement, which is the most expensive mistake this card could make.
  const wafProbeCard = useMemo(() => {
    // How many endpoints the LATEST run actually scanned. Counted from the scans sharing the newest
    // run_id, and only those carrying a result: a scan still pending or one that died before
    // producing anything has not scanned its endpoint, and counting it would overstate coverage.
    const scans = Array.isArray(wafProbeScans) ? wafProbeScans : [];
    const newestRunId = scans.find((s) => s?.run_id)?.run_id || null;
    const newestRun = newestRunId ? scans.filter((s) => s.run_id === newestRunId) : [];
    const targetsScanned = newestRunId
      ? newestRun.filter((s) => s.result).length
      // A single-endpoint run predates run_id, so one completed scan is one endpoint scanned.
      : (scans[0]?.result ? 1 : 0);

    // How many endpoints the IN-FLIGHT run covers, counted from its scan rows rather than from the
    // saved config. A run started with inline endpoints (the MCP run tools, or any API caller) never
    // writes to the config, so the card would otherwise report "0 configured" while visibly scanning
    // two of them. During a run the run's own target set IS the operative intent.
    const targetsInFlightRun = newestRun.some((s) => s.status === 'pending' || s.status === 'running')
      ? newestRun.length
      : 0;

    const empty = {
      state: 'none', rate: null, rateNote: null, rateMeasured: false,
      threads: null, blockers: 0, topBlocker: null, posture: null,
      runStatus: null, at: null, targetsScanned, targetsInFlightRun,
    };
    const raw = mostRecentWAFProbeScan?.result;
    if (!raw) {
      if (mostRecentWAFProbeScanStatus === 'error') return { ...empty, state: 'error' };
      return { ...empty, state: mostRecentWAFProbeScanStatus ? 'noresult' : 'none' };
    }

    let p;
    try {
      p = typeof raw === 'string' ? JSON.parse(raw) : raw;
    } catch (e) {
      return { ...empty, state: 'unreadable' };
    }

    // A result stored before the rewrite has no verdict block. Say so rather than reading v1
    // fields that no longer mean what they used to.
    if (!p.verdict) return { ...empty, state: 'legacy', at: mostRecentWAFProbeScan?.created_at };

    const v = p.verdict;
    const conf = v.safe_rps_confidence;
    const p0 = (v.will_break || []).find((w) => w.tier === 'P0');

    return {
      state: 'ok',
      rate: v.safe_rps || null,
      rateMeasured: conf === 'measured',
      rateNote: !v.safe_rps ? 'none established'
        : conf === 'measured' ? (v.safe_rps_verified ? 'measured & validated' : 'measured')
        : conf === 'inferred' ? 'inferred, not re-verified'
        : 'assumed, not measured',
      threads: v.safe_concurrency || null,
      blockers: v.counts?.p0 || 0,
      // The title, not the count. "Configured URL is not the canonical one" tells the operator
      // what to fix; "2 critical" sends them hunting through a modal for it.
      topBlocker: p0 ? p0.title : null,
      posture: v.posture || null,
      runStatus: p.run?.status || null,
      at: mostRecentWAFProbeScan?.created_at,
      targetsScanned,
      targetsInFlightRun,
      // The three things the card's own description promises to answer. Each is rendered only when
      // the probe actually established it, because "not measured" and "measured as none" are
      // different answers and the card must not blur them.
      concurrency: v.safe_concurrency || null,
      // Routing: whether every Host under the domain reaches the same application, which decides
      // whether subdomain-oriented discovery means anything on this target.
      //
      // Mapped from the probe's own verdict strings rather than compared against a guessed one. The
      // real value is "wildcard_vhost", and an === 'wildcard' test silently rendered the OPPOSITE
      // answer. Anything unrecognised renders nothing at all: a routing claim the probe did not make
      // is worse than a blank line.
      // The probe emits exactly two values here (tests_protocol.py:412): wildcard_vhost when almost
      // every Host tried returned the baseline application, specific_vhost otherwise. Read from the
      // source rather than guessed: an === 'wildcard' test rendered the OPPOSITE answer, and a
      // startsWith('wildcard') test silently dropped specific_vhost entirely.
      hostRoutingText: (() => {
        switch (p.results?.wildcard_host_routing?.verdict) {
          case 'wildcard_vhost':
            return 'Any Host under this domain serves the same application';
          case 'specific_vhost':
            return 'Hosts route to distinct applications';
          default:
            return null;
        }
      })(),
      // Volume: whether a rate limit was found at all, as opposed to a rate being assumed.
      rateLimited: p.results?.load_ramp?.verdict
        ? p.results.load_ramp.verdict !== 'no_limit_observed'
        : null,
    };
  }, [mostRecentWAFProbeScan, mostRecentWAFProbeScanStatus, wafProbeScans]);

  // How the probe's posture reads on the card. The wording is the operator's answer to "will my
  // scans get blocked", not the probe's internal enum.
  const WAF_POSTURE = {
    DEFENDED: { text: 'Actively blocking payloads', className: 'text-danger', icon: 'bi-shield-fill-exclamation' },
    PARTIALLY_DEFENDED: { text: 'Blocks some payload classes', className: 'text-warning', icon: 'bi-shield-fill' },
    OPEN: { text: 'No inline blocking observed', className: 'text-success', icon: 'bi-shield-slash' },
    INCONCLUSIVE: { text: 'Blocking behaviour inconclusive', className: 'text-muted', icon: 'bi-question-circle' },
    UNKNOWN: { text: 'Blocking not characterised', className: 'text-muted', icon: 'bi-question-circle' },
    REFUSED: { text: 'Probe refused to run', className: 'text-muted', icon: 'bi-slash-circle' },
  };

  // All three FFUF phases on the card. A scan that ran and found nothing must not look identical
  // to one that was never run, which is what a bare "Endpoints: 0" did.
  // Accumulated across every run of the flow, which is the point of the composer: a re-run adds
  // what is new instead of replacing what was there.
  const [ffufFindingCount, setFfufFindingCount] = useState(null);
  const [isFFUFFlowRunning, setIsFFUFFlowRunning] = useState(false);

  // Two numbers, because one of them was actively misleading on its own. `total` counts every row
  // ever stored, and a step pointed at an endpoint behind an expired credential contributes one row
  // per wordlist word: 5080 "findings" of which 4997 were the same 401. `notable` is total minus each
  // step's own baseline response, which is the count worth putting on a card.
  const [ffufNotableCount, setFfufNotableCount] = useState(null);

  const loadFuzzFindingCount = useCallback(async () => {
    if (!activeTarget) return;
    try {
      // limit=1 because only the counts are wanted here; the summary is computed over the whole set
      // server-side, so pulling rows to throw away would be waste.
      const res = await targetFetch(`/api/fuzz/${activeTarget.id}/findings?tool=ffuf&limit=1`);
      if (res.ok) {
        const data = await res.json();
        setFfufFindingCount(data.total || 0);
        setFfufNotableCount(data.summary && typeof data.summary.notable === 'number'
          ? data.summary.notable : null);
      }
    } catch (err) {
      console.error('Error loading fuzz findings:', err);
    }
  }, [activeTarget]);

  useEffect(() => { loadFuzzFindingCount(); }, [loadFuzzFindingCount]);

  // What the flow is doing, read from the server rather than remembered from a click.
  //
  // A run belongs to the target, not to the browser tab that started it: reloading the page used to
  // show an idle card over a running scan, and a run started from the MCP was invisible here
  // entirely. Polling one endpoint fixes both, and is also how the card knows how many steps the
  // flow has when nothing is running.
  const [ffufRun, setFfufRun] = useState(null);
  const [ffufFlowSteps, setFfufFlowSteps] = useState({ enabled: 0, total: 0 });

  // Raising a toast, in one call.
  //
  // A warning stays up far longer than a success, because they are read differently: a success is
  // confirmation of something you just did and already expected, and a warning is news. The blocked
  // step message in particular is several lines naming which rounds will not run, and three seconds
  // is not enough to read that, which is the reason it used to be an alert() instead.
  const notify = useCallback((title, message, variant = 'success') => {
    setToastTitle(title);
    setToastMessage(message);
    setToastVariant(variant);
    setShowToast(true);
    setTimeout(() => setShowToast(false), variant === 'warning' ? 12000 : 3000);
  }, []);

  const loadFuzzRunState = useCallback(async () => {
    if (!activeTarget) return null;
    try {
      const res = await targetFetch(`/api/fuzz/${activeTarget.id}/latest-run`);
      if (!res.ok) return null;
      const data = await res.json();
      setFfufFlowSteps({ enabled: data.enabled_steps || 0, total: data.total_steps || 0 });
      setFfufRun(data.run || null);
      return data.run || null;
    } catch {
      return null;
    }
  }, [activeTarget]);

  // Poll while something is running, and once on arrival to discover a run already in flight.
  useEffect(() => {
    let live = true;
    let timer = null;
    const tick = async () => {
      const run = await loadFuzzRunState();
      if (!live) return;
      if (run && run.running) {
        timer = setTimeout(tick, 3000);
      } else if (run && !run.running) {
        loadFuzzFindingCount();
      }
    };
    tick();
    return () => { live = false; if (timer) clearTimeout(timer); };
  }, [loadFuzzRunState, loadFuzzFindingCount]);

  const isFFUFRunning = !!(ffufRun && ffufRun.running) || isFFUFFlowRunning;

  // How much of the discovered surface each parameter tool is actually pointed at.
  //
  // "Parameters: 8" says nothing about coverage: eight found across every endpoint in scope and eight
  // found across two of nineteen are different results, and only one of them means the surface has
  // been looked at. The selection lives server-side, which is also what the scan reads, so the card
  // and the run cannot disagree about what is enabled.
  const [paramTargetCounts, setParamTargetCounts] = useState({ arjun: null, x8: null });

  const loadParamTargetCounts = useCallback(async () => {
    if (!activeTarget) return;
    const next = {};
    await Promise.all(['arjun', 'x8'].map(async (tool) => {
      try {
        const res = await targetFetch(`/api/param-enum/${activeTarget.id}/targets?tool=${tool}`);
        if (res.ok) {
          const data = await res.json();
          next[tool] = { enabled: data.enabled || 0, total: data.total || 0 };
        }
      } catch {
        next[tool] = null;
      }
    }));
    setParamTargetCounts((prev) => ({ ...prev, ...next }));
  }, [activeTarget]);

  useEffect(() => { loadParamTargetCounts(); }, [loadParamTargetCounts]);

  // The Scan button runs the flow. Each round is an independent ffuf invocation run in order.
  const startFFUFFlow = async () => {
    if (!activeTarget) return;
    const go = async (acknowledge) => {
      const res = await targetFetch(`/api/fuzz/${activeTarget.id}/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tool: 'ffuf', acknowledge }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.status === 409 && data.acknowledgeable) {
        if (await confirmDialog({
          title: 'Confirm Large Fuzz Run',
          message: data.reason + ' Run it anyway?',
          confirmLabel: 'Run Anyway',
          variant: 'warning',
        })) {
          return go(true);
        }
        return null;
      }
      // A second run of the same flow is refused rather than queued: two would send twice the paced
      // rate at one target.
      if (res.status === 409) {
        notify('Already running', data.reason || 'A run for this flow is already going.', 'warning');
        return null;
      }
      if (!res.ok) {
        notify('Flow did not start',
          data.message || data.reason || 'The flow could not start', 'warning');
        return null;
      }
      return data;
    };

    setIsFFUFFlowRunning(true);
    const started = await go(false).catch((err) => { setIsFFUFFlowRunning(false); throw err; });
    if (!started) { setIsFFUFFlowRunning(false); return false; }

    // Steps refused before the run started were reported here and thrown away, so a three-step flow
    // that ran one step looked like a clean run. Saying it at the moment the operator clicked is the
    // only point where they can still do something about it.
    if (started.blocked && started.blocked.length > 0) {
      const covered = `${started.steps} of ${started.steps + started.blocked.length}`;
      notify(`Covering ${covered} steps`,
        `${started.blocked.length} step(s) will not run:\n\n${started.blocked.join('\n\n')}`,
        'warning');
    }

    // Progress is read from the server by the latest-run effect, which polls for as long as anything
    // is running and picks up runs this tab did not start. All this has to do is stop claiming to be
    // running once that effect has something to say.
    await loadFuzzRunState();
    setIsFFUFFlowRunning(false);
  };

  const startArjunScan = () => {
    return initiateArjunScan(
      activeTarget,
      setIsArjunScanning,
      setArjunScans,
      setMostRecentArjunScan,
      setMostRecentArjunScanStatus
    );
  };

  const startX8Scan = () => {
    return initiateX8Scan(
      activeTarget,
      setIsX8Scanning,
      setX8Scans,
      setMostRecentX8Scan,
      setMostRecentX8ScanStatus
    );
  };

  const handleOpenKatanaURLResultsModal = () => setCrawlerResultsTool('katana');
  const handleOpenLinkFinderURLResultsModal = () => setShowLinkFinderURLResultsModal(true);
  const handleCloseLinkFinderURLResultsModal = () => setShowLinkFinderURLResultsModal(false);
  const handleOpenWaybackURLsResultsModal = () => setCrawlerResultsTool('waybackurls');
  
  const handleOpenArjunConfigModal = () => setShowArjunConfigModal(true);
  const handleCloseArjunConfigModal = () => setShowArjunConfigModal(false);
  const handleOpenArjunResultsModal = () => setShowArjunResultsModal(true);
  const handleCloseArjunResultsModal = () => setShowArjunResultsModal(false);
  
  
  const handleOpenX8ConfigModal = () => setShowX8ConfigModal(true);
  const handleCloseX8ConfigModal = () => setShowX8ConfigModal(false);
  const handleOpenX8ResultsModal = () => setShowX8ResultsModal(true);
  const handleCloseX8ResultsModal = () => setShowX8ResultsModal(false);
  const handleOpenGAUURLResultsModal = () => setCrawlerResultsTool('gau');
  const handleOpenGoSpiderURLResultsModal = () => setCrawlerResultsTool('gospider');
  const handleOpenFFUFURLResultsModal = () => setShowFFUFURLResultsModal(true);
  const handleCloseFFUFURLResultsModal = () => setShowFFUFURLResultsModal(false);
  // Header/Cookie fuzzing modes for FFUF. Backend wiring for these modes is pending;
  // the Configure modal (Headers/Cookies tabs) and Results modal tabs are in place.
  const handleOpenWAFProbeResultsModal = () => setShowWAFProbeResultsModal(true);
  const handleCloseWAFProbeResultsModal = () => setShowWAFProbeResultsModal(false);
  const handleOpenManualCrawlResultsModal = async () => {
    setShowManualCrawlResultsModal(true);
    if (activeTarget) {
      checkManualCrawlConnection();
      loadManualCrawlMetrics();
    }
  };
  const handleCloseManualCrawlResultsModal = () => {
    setShowManualCrawlResultsModal(false);
    loadManualCrawlMetrics();
  };
  
  const handleOpenExtensionInstallModal = () => setShowExtensionInstallModal(true);
  const handleCloseExtensionInstallModal = () => setShowExtensionInstallModal(false);

  // Consolidate is asynchronous now, because folding tens of thousands of archive rows inside an
  // HTTP handler ties up the connection until the browser gives up.
  const handleConsolidateEndpoints = async () => {
    if (!activeTarget) return;

    setIsConsolidatingEndpoints(true);
    setEndpointWorkflowError('');
    try {
      const response = await targetFetch(`/api/consolidated-endpoints/${activeTarget.id}/consolidate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });
      if (!response.ok) throw new Error(await response.text() || 'Failed to start consolidation');

      const { scan_id: scanId } = await response.json();

      const poll = async () => {
        if (activeTargetRef.current?.id !== activeTarget.id) return;
        try {
          const statusResp = await targetFetch(
            `/api/consolidated-endpoints/${activeTarget.id}/status/${scanId}`);
          if (!statusResp.ok) throw new Error('Lost track of the consolidation run');
          const status = await statusResp.json();

          if (status.status === 'success') {
            setConsolidatedEndpointCount(status.endpoint_count || 0);
            setIsConsolidatingEndpoints(false);
            loadEndpointValidationSummary();
          } else if (status.status === 'error') {
            setEndpointWorkflowError(status.error || 'Consolidation failed');
            setIsConsolidatingEndpoints(false);
          } else {
            setTimeout(poll, 1500);
          }
        } catch (err) {
          setEndpointWorkflowError(err.message);
          setIsConsolidatingEndpoints(false);
        }
      };
      poll();
    } catch (err) {
      setEndpointWorkflowError(err.message);
      setIsConsolidatingEndpoints(false);
    }
  };

  // Investigate is both phases as one run: Validate, then Investigate whatever Validate did not
  // rule out.
  //
  // They were two buttons, and the ordering was left to the operator. Investigating first on a
  // target that answers 200 with its login page for every path produces several thousand copies of
  // one page presented as several thousand findings, and nothing on screen says so.
  const handleInvestigateEndpoints = async (acknowledge = false) => {
    if (!activeTarget) return;

    setIsEndpointScanRunning(true);
    setEndpointWorkflowError('');
    try {
      const response = await targetFetch(`/api/endpoint-scan/${activeTarget.id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ acknowledge })
      });

      if (response.status === 409) {
        // Either a competing scan, or the probe found the saved credentials are dead. Both are
        // worth surfacing verbatim; a generic failure hides the one thing the operator can act on.
        let reason = await response.text();
        try { reason = JSON.parse(reason).reason || reason; } catch (e) { /* plain text */ }
        setEndpointWorkflowError(reason);
        setIsEndpointScanRunning(false);
        return false;
      }
      if (!response.ok) throw new Error(await response.text() || 'Failed to start the endpoint scan');

      const { run_id: runId } = await response.json();
      // Shared poll loop, also used to resume tracking after a page refresh. It owns
      // isEndpointScanRunning and the dedupe ref from here on.
      pollEndpointScanRun(runId);
    } catch (err) {
      setEndpointWorkflowError(err.message);
      setIsEndpointScanRunning(false);
      return false;
    }
  };

  // Operator stop. The server flips the run and its active sub-scan to cancelled; the poll loop sees
  // the terminal status and clears the running state, so there is no separate UI bookkeeping here.
  const handleCancelEndpointScan = async () => {
    const runId = endpointScanRun?.run_id;
    if (!activeTarget || !runId) return;
    try {
      await targetFetch(`/api/endpoint-scan/${activeTarget.id}/cancel/${runId}`, { method: 'POST' });
    } catch (err) {
      setEndpointWorkflowError(err.message);
    }
  };

  const endpointValidationCounts = useMemo(
    () => endpointValidation?.counts || {}, [endpointValidation]);

  // A count of zero is a measurement. A dash means nothing has looked yet.
  //
  // The counts map only carries the verdicts that actually occurred, so `counts.unverified ?? '-'`
  // rendered a dash on a run where nothing was unverified, which reads as "not measured" when it
  // is in fact the best possible outcome.
  //
  // A run IN PROGRESS is the third case and it was being reported as the second. The API sends
  // counts: {} until the run finishes, so every verdict rendered 0 next to a four-figure endpoint
  // count: "1090 Endpoints, 0 Valid, 0 Unverified, 0 Ruled Out", which reads as a finished run that
  // found nothing rather than one that has classified fifty of them so far. Only a finished run has
  // measured anything, so only a finished run gets to show a number.
  const verdictCount = useCallback((key) => {
    const status = endpointValidation?.status;
    if (!status || status === 'not_run' || status === 'pending' || status === 'running') return '-';
    // A run can also END without producing a summary. An interrupted one is the live case: its rows
    // are in the results table but counts was never written, so every verdict would render 0 beside
    // a four-figure endpoint count and read as "checked, found nothing". An empty map means nothing
    // reportable exists, whatever the status says.
    //
    // Inside a POPULATED map a missing key still means zero, which is the distinction the original
    // version of this function was written to preserve: a run where nothing came back unverified
    // measured zero unverified, and that is a result rather than an absence.
    if (!endpointValidationCounts || Object.keys(endpointValidationCounts).length === 0) return '-';
    return endpointValidationCounts[key] ?? 0;
  }, [endpointValidation, endpointValidationCounts]);

  // The label on the Investigate button while it runs. One button covering two phases has to say
  // which one is moving, or a run that spends twenty minutes in phase 1 looks hung.
  // Progress for the two hidden-parameter tools, shown on their Scan buttons while they run.
  //
  // Both counters advance a WHOLE GROUP at a time, not per endpoint: arjunUtils.go:265 and
  // x8Utils.go:220 both do `processed += len(g.Targets)` after the group's process exits. So the
  const endpointScanProgressLabel = useMemo(() => {
    if (!isEndpointScanRunning) return '';
    const phase = endpointScanRun?.phase;
    if (phase === 'validate') {
      const v = endpointScanRun?.validation;
      return v?.processed_endpoints
        ? `Validating ${v.processed_endpoints}/${v.total_endpoints}`
        : 'Validating...';
    }
    if (phase === 'investigate') {
      const i = endpointScanRun?.investigation;
      return i?.processed_endpoints
        ? `Investigating ${i.processed_endpoints}/${i.total_endpoints}`
        : 'Investigating...';
    }
    return 'Starting...';
  }, [isEndpointScanRunning, endpointScanRun]);

  // Numeric progress for the card's progress bar. The current phase's own done/total: validate counts
  // to the consolidated total, investigate to the eligible subset. `measured` is false until the phase
  // reports a total, so the bar can show an indeterminate "working" state instead of a misleading 0.
  const endpointScanProgress = useMemo(() => {
    if (!isEndpointScanRunning) return null;
    const phase = endpointScanRun?.phase;
    const p = phase === 'investigate' ? endpointScanRun?.investigation
      : phase === 'validate' ? endpointScanRun?.validation
        : null;
    const total = p?.total_endpoints || 0;
    const done = p?.processed_endpoints || 0;
    const pct = total > 0 ? Math.min(Math.round((done / total) * 100), 100) : 0;
    return { pct, measured: total > 0, label: endpointScanProgressLabel };
  }, [isEndpointScanRunning, endpointScanRun, endpointScanProgressLabel]);

  const loadEndpointValidationSummary = useCallback(async () => {
    if (!activeTarget) return;
    try {
      const resp = await targetFetch(`/api/endpoint-validation/${activeTarget.id}/latest`);
      if (resp.ok) setEndpointValidation(await resp.json());
    } catch (err) {
      // A target that has never been validated is the normal case, not an error.
    }
  }, [activeTarget]);

  // Guards against two poll loops running at once: a manual Investigate click plus a refresh-resume,
  // or activeTarget re-firing the mount effect while a scan is already being tracked.
  const endpointScanPollActiveRef = useRef(false);

  const pollEndpointScanRun = useCallback((runId) => {
    if (!activeTarget || !runId || endpointScanPollActiveRef.current) return;
    endpointScanPollActiveRef.current = true;
    setIsEndpointScanRunning(true);
    const poll = async () => {
      if (activeTargetRef.current?.id !== activeTarget.id) return;
      try {
        const statusResp = await targetFetch(`/api/endpoint-scan/${activeTarget.id}/status/${runId}`);
        if (!statusResp.ok) throw new Error('Lost track of the endpoint scan');
        const status = await statusResp.json();
        setEndpointScanRun(status);
        if (['success', 'partial', 'aborted', 'error', 'cancelled'].includes(status.status)) {
          endpointScanPollActiveRef.current = false;
          setIsEndpointScanRunning(false);
          if (status.status === 'error') {
            setEndpointWorkflowError(status.error || 'The endpoint scan failed');
          }
          loadEndpointValidationSummary();
          loadConsolidatedEndpointCount();
        } else {
          setTimeout(poll, 2000);
        }
      } catch (err) {
        endpointScanPollActiveRef.current = false;
        setIsEndpointScanRunning(false);
        setEndpointWorkflowError(err.message);
      }
    };
    poll();
  }, [activeTarget, loadEndpointValidationSummary]);

  const loadEndpointScanRun = useCallback(async () => {
    if (!activeTarget) return;
    try {
      const resp = await targetFetch(`/api/endpoint-scan/${activeTarget.id}/latest`);
      if (resp.ok) {
        const run = await resp.json();
        setEndpointScanRun(run.status === 'not_run' ? null : run);
        // Resume tracking a scan still running after a page refresh. Without this the card freezes on
        // the last snapshot - isEndpointScanRunning is false, so no progress label and no polling -
        // which reads as "the scan vanished", exactly what happened on a refresh mid-run.
        if ((run.status === 'running' || run.status === 'pending') && run.run_id) {
          pollEndpointScanRun(run.run_id);
        }
      }
    } catch (err) {
      // A target that has never been scanned is the normal case, not an error.
    }
  }, [activeTarget, pollEndpointScanRun]);

  // Declared after loadEndpointValidationSummary and loadEndpointScanRun on purpose. A hook's
  // dependency array is evaluated while the component body runs, so referencing a callback above
  // its own const declaration throws a temporal dead zone error and nothing renders at all.
  useEffect(() => { loadEndpointValidationSummary(); }, [loadEndpointValidationSummary]);
  useEffect(() => { loadEndpointScanRun(); }, [loadEndpointScanRun]);

  const handleOpenManageEndpointsModal = async () => {
    setShowManageEndpointsModal(true);
    if (activeTarget) {
      loadConsolidatedEndpointCount();
    }
  };

  const handleCloseManageEndpointsModal = () => setShowManageEndpointsModal(false);

  const handleOpenEndpointScanResultsModal = () => setShowEndpointScanResultsModal(true);
  const handleCloseEndpointScanResultsModal = () => {
    setShowEndpointScanResultsModal(false);
    // An override applied from Manage Endpoints changes the verdicts behind these counts, so the
    // card is refreshed on close rather than left showing what was true when the modal opened.
    loadEndpointValidationSummary();
  };

  const loadConsolidatedEndpointCount = async () => {
    if (!activeTarget) return;
    
    try {
      const response = await targetFetch(`/api/consolidated-endpoints/${activeTarget.id}`);
      if (response.ok) {
        const data = await response.json();
        setConsolidatedEndpointCount(data.length || 0);
      }
    } catch (err) {
      console.error('Error loading consolidated endpoint count:', err);
    }
  };
  
  const handleOpenTargetUrl = () => {
    if (activeTarget && activeTarget.scope_target) {
      window.open(activeTarget.scope_target, '_blank', 'noopener,noreferrer');
    }
  };

  const loadManualCrawlMetrics = async () => {
    if (!activeTarget) {
      setManualCrawlAuthHostCount(0);
      setManualCrawlDirectCount(0);
      setManualCrawlAdjacentCount(0);
      setManualCrawlAdjacentHostCount(0);
      return;
    }

    try {
      const [hostsResponse, endpointsResponse] = await Promise.all([
        targetFetch(`/api/manual-crawl/hosts/${activeTarget.id}`),
        targetFetch(`/api/manual-crawl/endpoints/${activeTarget.id}`)
      ]);

      if (hostsResponse.ok) {
        const hostsData = await hostsResponse.json();
        setManualCrawlAuthHostCount(hostsData?.auth_host_count || 0);
      } else {
        setManualCrawlAuthHostCount(0);
      }

      if (endpointsResponse.ok) {
        const endpoints = await endpointsResponse.json();
        const list = Array.isArray(endpoints) ? endpoints : [];
        const adjacent = list.filter((e) => !e.is_direct);
        setManualCrawlDirectCount(list.filter((e) => e.is_direct).length);
        setManualCrawlAdjacentCount(adjacent.length);
        setManualCrawlAdjacentHostCount(
          new Set(adjacent.map((e) => e.host).filter(Boolean)).size
        );
      } else {
        setManualCrawlDirectCount(0);
        setManualCrawlAdjacentCount(0);
        setManualCrawlAdjacentHostCount(0);
      }
    } catch (err) {
      console.error('Error loading manual crawl metrics:', err);
      setManualCrawlAuthHostCount(0);
      setManualCrawlDirectCount(0);
      setManualCrawlAdjacentCount(0);
      setManualCrawlAdjacentHostCount(0);
    }
  };

  const checkManualCrawlConnection = async () => {
    if (!activeTarget) return;
    try {
      const response = await targetFetch(`/api/manual-crawl/sessions/${activeTarget.id}`);
      if (response.ok) {
        const sessions = await response.json();
        // `is_live` is heartbeat-derived, not just status='active'. A browser extension whose MV3
        // service worker was terminated leaves the row 'active' forever, which used to make this
        // card claim it was recording when nothing was being captured.
        const liveSession = Array.isArray(sessions) ? (sessions.find(s => s.is_live) || null) : null;
        const hasLive = Boolean(liveSession);

        // Recording just ended. Pull the counts immediately, then once more shortly after: the
        // extension flushes its remaining queue around the same moment it stops, so the last batch
        // can land a beat after the session is marked complete.
        if (manualCrawlWasLiveRef.current && !hasLive) {
          loadManualCrawlMetrics();
          clearTimeout(manualCrawlRefreshTimeoutRef.current);
          manualCrawlRefreshTimeoutRef.current = setTimeout(loadManualCrawlMetrics, 3000);
        }
        manualCrawlWasLiveRef.current = hasLive;

        setManualCrawlConnected(hasLive);
        setManualCrawlLiveSession(liveSession);
      } else {
        manualCrawlWasLiveRef.current = false;
        setManualCrawlConnected(false);
        setManualCrawlLiveSession(null);
      }
    } catch (err) {
      console.error('Error checking manual crawl connection:', err);
      setManualCrawlConnected(false);
      setManualCrawlLiveSession(null);
    }
  };

  useEffect(() => {
    manualCrawlWasLiveRef.current = false;

    if (activeTarget) {
      loadManualCrawlMetrics();
      if (activeTarget.type === 'URL') {
        checkManualCrawlConnection();
        // Poll the counts alongside liveness so the card tracks a recording as it happens, not
        // only after the target is switched.
        const interval = setInterval(() => {
          checkManualCrawlConnection();
          loadManualCrawlMetrics();
        }, 15000);
        return () => {
          clearInterval(interval);
          // Cancel the post-stop refresh: it closes over this render's target, so letting it fire
          // after a target switch would write the previous target's counts onto the new card.
          clearTimeout(manualCrawlRefreshTimeoutRef.current);
        };
      }
    } else {
      setManualCrawlDirectCount(0);
      setManualCrawlAdjacentCount(0);
      setManualCrawlAdjacentHostCount(0);
      setManualCrawlAuthHostCount(0);
    }
  }, [activeTarget]);
  const handleOpenApplicationQuestionsModal = () => setShowApplicationQuestionsModal(true);
  const handleCloseApplicationQuestionsModal = () => { setShowApplicationQuestionsModal(false); fetchThreatModelCounts(); };
  const handleOpenMechanismsModal = () => setShowMechanismsModal(true);
  const handleCloseMechanismsModal = () => { setShowMechanismsModal(false); fetchThreatModelCounts(); };
  const handleOpenNotableObjectsModal = () => setShowNotableObjectsModal(true);
  const handleCloseNotableObjectsModal = () => { setShowNotableObjectsModal(false); fetchThreatModelCounts(); };
  const handleOpenSecurityControlsModal = () => setShowSecurityControlsModal(true);
  const handleCloseSecurityControlsModal = () => { setShowSecurityControlsModal(false); fetchThreatModelCounts(); };
  const handleOpenThreatModelModal = async () => {
    setShowThreatModelModal(true);
    if (activeTarget) {
      try {
        const mechanismsResponse = await targetFetch(
          `/api/mechanisms/${activeTarget.id}/examples`
        );
        if (mechanismsResponse.ok) {
          const mechanismsData = await mechanismsResponse.json();
          const uniqueMechanisms = [...new Set(mechanismsData.map(m => m.mechanism))];
          setMechanismsForThreatModel(uniqueMechanisms);
        }
      } catch (error) {
        console.error('Error fetching mechanisms:', error);
      }
      
      try {
        const objectsResponse = await targetFetch(
          `/api/notable-objects/${activeTarget.id}`
        );
        if (objectsResponse.ok) {
          const objectsData = await objectsResponse.json();
          const objectNames = objectsData.map(o => o.object_name);
          setNotableObjectsForThreatModel(objectNames);
        }
      } catch (error) {
        console.error('Error fetching notable objects:', error);
      }

      try {
        const controlsResponse = await targetFetch(
          `/api/security-controls/${activeTarget.id}/notes`
        );
        if (controlsResponse.ok) {
          const controlsData = await controlsResponse.json();
          const uniqueControls = [...new Set(controlsData.map(c => c.control_name))];
          setSecurityControlsForThreatModel(uniqueControls);
        }
      } catch (error) {
        console.error('Error fetching security controls:', error);
      }
    }
  };
  // Re-read on close so a threat added or deleted in the modal is reflected in the results section
  // below it without a page reload.
  const handleCloseThreatModelModal = () => {
    setShowThreatModelModal(false);
    fetchThreatModelResults();
    // Deleting a threat cascades its flow links away in the database, so the links are re-read here
    // too. Without this the section would still show mappings for a threat that no longer exists.
    fetchThreatFlowLinks();
  };
  const handleOpenPossibleAttacksModal = (category) => {
    setPossibleAttacksCategory(category && category.key ? category.key : category);
    setShowPossibleAttacksModal(true);
  };
  const handleClosePossibleAttacksModal = () => setShowPossibleAttacksModal(false);
  // Attack Vectors: one request carrying user-controlled input, identified by verb, host, path, the
  // parameter in play and where the payload goes.
  const [attackVectorCounts, setAttackVectorCounts] = useState({});
  // Per-insertion-point counts and the named gaps. Every scan below is bounded by this: a point with
  // no vectors will be reported clean by every tool in every section, for the sole reason that
  // nothing was ever sent there.
  const [attackVectorCoverage, setAttackVectorCoverage] = useState(null);
  const [isConsolidatingAttackVectors, setIsConsolidatingAttackVectors] = useState(false);
  // The reflection probe. A SEPARATE STEP from consolidation, deliberately: consolidation sends no
  // HTTP requests at all and stays that way, so the operator decides when this target starts
  // receiving canaries. Same shape as Consolidate -> Validate -> Investigate -> Manage on the
  // endpoint workflow.
  const [attackVectorReflection, setAttackVectorReflection] = useState(null);
  // Why the reflection row is not on screen, when it is not. Null means there is nothing to say.
  // An unreadable probe status is NEWS: it leaves every vector's reflection unknown, and an unknown
  // that renders as an absent row is indistinguishable from a target where nothing reflects.
  const [attackVectorReflectionError, setAttackVectorReflectionError] = useState(null);
  const [isProbingReflection, setIsProbingReflection] = useState(false);
  const [showAddAttackVectorModal, setShowAddAttackVectorModal] = useState(false);
  const [showAttackVectorsModal, setShowAttackVectorsModal] = useState(false);
  const [showAttackVectorConfigureModal, setShowAttackVectorConfigureModal] = useState(false);
  const [showPointersModal, setShowPointersModal] = useState(false);
  // The third pass of Investigate. The two reflection passes report through
  // attackVectorReflection above; this is the classifier pass that runs after them, and until now
  // it ran, wrote its coverage and its verdicts, and told the operator nothing at all.
  const [triageRunStatus, setTriageRunStatus] = useState(null);
  const [triageRunError, setTriageRunError] = useState(null);
  const [showTriageRunModal, setShowTriageRunModal] = useState(false);
  // Starting Point, not Consolidate: the repeater used to be a button on the attack vectors card and
  // its flag was declared here with the rest of them. It is its own row at the top of the workflow
  // now, because replaying a captured request is where a URL target's testing starts.
  //
  // Five flags rather than one plus a tab index. These were tabs in a single modal and are now
  // separate modals, which is what lets the flow view hand a request to the repeater: a tab cannot
  // open another tab and leave the first one's state alone.
  const [showFlowConfigureModal, setShowFlowConfigureModal] = useState(false);
  const [showRequestFlowBuilderModal, setShowRequestFlowBuilderModal] = useState(false);
  const [showReplayRequestsModal, setShowReplayRequestsModal] = useState(false);
  const [showRequestFlowsModal, setShowRequestFlowsModal] = useState(false);
  // Same reasoning as repeaterCaptureId below, for the flows -> builder handover: null means the
  // builder was opened from its own button and should start on its own list.
  const [builderInitialFlowId, setBuilderInitialFlowId] = useState(null);
  // The handover itself. Held here, above both modals, because it is the one piece of state neither
  // of them can own: the flow view is closing at the moment it is set and the repeater is not mounted
  // yet. Null means the repeater was opened straight from its own button and should start empty.
  const [repeaterCaptureId, setRepeaterCaptureId] = useState(null);
  // The second handover into the repeater, for bytes that have no capture id because they are not in
  // the crawl corpus: a tool finding's request. Same reason it lives up here as the id above, and the
  // two are mutually exclusive by construction - every handler below sets one and clears the other,
  // so the repeater is never handed two different requests in one commit.
  const [repeaterRawRequest, setRepeaterRawRequest] = useState(null);

  // The four numbers above those five buttons. Null until the first read lands, which the card
  // renders as n/a rather than as four zeroes: a card that says 0 before it has asked is a card that
  // tells the operator there is nothing here on every single page load.
  const [flowCardMetrics, setFlowCardMetrics] = useState(null);

  const loadFlowCardMetrics = useCallback(async () => {
    if (!activeTarget) { setFlowCardMetrics(null); return; }
    try {
      const res = await targetFetch(`/api/flow-metrics/${activeTarget.id}`);
      if (!res.ok) { setFlowCardMetrics(null); return; }
      setFlowCardMetrics(await res.json());
    } catch {
      // Blanked to n/a rather than left showing the last target's numbers. Four counts belonging to
      // a target the operator has moved away from is worse than four honest gaps.
      setFlowCardMetrics(null);
    }
  }, [activeTarget]);

  // Read on arrival and again every time one of the five modals CLOSES, because all five change one
  // of these numbers: Configure changes the selection, Detect Flows adds flows, the builder adds
  // built flows, the repeater saves versions, and the flow view is where a flow gets promoted into
  // the builder. One effect keyed on "none of them is open" does all of it - opening a modal changes
  // the flag to true and fetches nothing, closing it changes back and refreshes.
  const flowModalsOpen = showFlowConfigureModal
    || showRequestFlowBuilderModal || showReplayRequestsModal || showRequestFlowsModal;
  useEffect(() => {
    if (!flowModalsOpen) loadFlowCardMetrics();
  }, [flowModalsOpen, loadFlowCardMetrics]);

  // ACTIVE FLOW DETECTION now runs from the Request Flow Replay card, not a modal. The Detect Flows
  // button starts a run with the config saved in the Configure modal (empty body -> saved config) and
  // the card shows its progress. detectRun is the latest /status object, or a small locally-made
  // {status:'starting'|'error', ...} while a start is in flight or has failed; null means nothing has
  // been shown for this target yet.
  const [detectRun, setDetectRun] = useState(null);
  const [detectStarting, setDetectStarting] = useState(false);
  const detectPollRef = useRef(null);

  const stopDetectPolling = useCallback(() => {
    if (detectPollRef.current) {
      clearInterval(detectPollRef.current);
      detectPollRef.current = null;
    }
  }, []);

  const DETECT_TERMINAL = useMemo(
    () => new Set(['completed', 'aborted', 'cancelled', 'error', 'idle']),
    []
  );

  const pollDetectStatus = useCallback(async (targetId) => {
    try {
      const res = await targetFetch(`/api/flow-detection/${targetId}/status`);
      if (!res.ok) return;
      const s = await res.json();
      setDetectRun(s);
      if (DETECT_TERMINAL.has(s.status)) {
        stopDetectPolling();
        setDetectStarting(false);
        // The run wrote captures and flows, so the card's four numbers are stale until re-read.
        loadFlowCardMetrics();
      }
    } catch {
      // Transient network error; the interval keeps trying rather than tearing the run's UI down.
    }
  }, [DETECT_TERMINAL, stopDetectPolling, loadFlowCardMetrics]);

  const handleRunDetectFlows = useCallback(async () => {
    if (!activeTarget || detectStarting) return;
    const targetId = activeTarget.id;
    setDetectStarting(true);
    setDetectRun({ status: 'starting' });
    try {
      // EMPTY BODY. The server reads that as "use the saved config", which is what the Configure
      // modal wrote. Sending a config inline here would be a second source of truth for the run.
      const res = await targetFetch(`/api/flow-detection/${targetId}/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '',
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        // 409 already-running is not an error to show: another run (or this one, double-clicked) is
        // live, so fall through to polling and let the card display the run in progress.
        if (res.status === 409) {
          setDetectRun({ status: 'running' });
        } else {
          const msg = (data && (data.message || data.error)) || `Could not start the run (${res.status}).`;
          setDetectRun({ status: 'error', last_error: msg });
          setDetectStarting(false);
          return;
        }
      } else {
        setDetectRun({
          status: 'running',
          planned: (data && data.planned) || 0,
          sent: 0,
          rps: data && data.rps,
        });
      }
      stopDetectPolling();
      detectPollRef.current = setInterval(() => pollDetectStatus(targetId), 1500);
      pollDetectStatus(targetId);
    } catch (err) {
      setDetectRun({ status: 'error', last_error: `Could not reach the framework: ${err.message}` });
      setDetectStarting(false);
    }
  }, [activeTarget, detectStarting, stopDetectPolling, pollDetectStatus]);

  const handleCancelDetectFlows = useCallback(async () => {
    if (!activeTarget) return;
    try {
      await targetFetch(`/api/flow-detection/${activeTarget.id}/cancel`, { method: 'POST' });
    } catch {
      // Ignore: the poll picks up the cancelling -> cancelled transition either way.
    }
  }, [activeTarget]);

  // On target change: drop any run UI from the previous target, then ask once whether THIS target has
  // a run in progress (e.g. after a page refresh) and resume polling if so. A terminal or idle run is
  // not surfaced on arrival - a stale "completed" banner on every page load is noise.
  useEffect(() => {
    stopDetectPolling();
    setDetectRun(null);
    setDetectStarting(false);
    if (!activeTarget) return undefined;
    const targetId = activeTarget.id;
    let cancelled = false;
    (async () => {
      try {
        const res = await targetFetch(`/api/flow-detection/${targetId}/status`);
        if (!res.ok || cancelled) return;
        const s = await res.json();
        if (cancelled) return;
        if (['running', 'pending', 'cancelling'].includes(s.status)) {
          setDetectRun(s);
          detectPollRef.current = setInterval(() => pollDetectStatus(targetId), 1500);
        }
      } catch {
        // No run info is a normal state; the card just shows the buttons.
      }
    })();
    return () => { cancelled = true; stopDetectPolling(); };
  }, [activeTarget, stopDetectPolling, pollDetectStatus]);

  const detectRunLive = Boolean(detectRun
    && ['starting', 'running', 'pending', 'cancelling'].includes(detectRun.status));

  // XSS. One status object per tool, keyed by tool key, holding both the eligibility figures (which
  // exist before any scan has run, so the card can say 27/71 up front) and the latest run.
  const [vectorToolStatus, setVectorToolStatus] = useState({});
  const [vectorTool, setVectorTool] = useState(null);
  const [showVectorConfigModal, setShowVectorConfigModal] = useState(false);
  const [showVectorResultsModal, setShowVectorResultsModal] = useState(false);

  const loadAttackVectorCounts = useCallback(async () => {
    if (!activeTarget) return;
    try {
      const res = await targetFetch(`/api/attack-vectors/${activeTarget.id}/summary`);
      if (res.ok) setAttackVectorCounts(await res.json());
      // Coverage is fetched alongside the totals because a total on its own is misleading: 54
      // vectors reads as thorough right up until you notice that none of them is a header.
      const cov = await targetFetch(`/api/attack-vectors/${activeTarget.id}/coverage`);
      if (cov.ok) setAttackVectorCoverage(await cov.json());
    } catch {
      // A target that has never been consolidated has no summary, which the card shows as dashes.
    }
  }, [activeTarget]);

  useEffect(() => { loadAttackVectorCounts(); }, [loadAttackVectorCounts]);

  // Whether the LAST answer said a run was in flight. A poll that sees running go from true to
  // false is the only moment a background run has to announce itself; without this the card would
  // quietly stop moving and the operator would have to guess it had finished.
  const probeWasRunning = useRef(false);

  // The probe's own summary, fetched separately from the coverage counts because it changes on its
  // own schedule: a run in progress repolls this and nothing else.
  //
  // THE FAILURE IS SHOWN, NOT SWALLOWED. This read used to call a route that was never registered
  // and catch the 404 into silence, which drew the card with no reflection row at all: identical on
  // screen to a target where nothing reflects. A probe surface that fails invisibly is the exact
  // defect the probe exists to prevent, so a read that does not land says so in the card.
  const loadAttackVectorReflection = useCallback(async () => {
    // Cleared rather than left standing: an error belongs to the target it was read for, and a
    // warning about a target the operator has moved away from is worse than no warning.
    if (!activeTarget) { setAttackVectorReflection(null); setAttackVectorReflectionError(null); return; }
    try {
      const res = await targetFetch(`/api/attack-vectors/${activeTarget.id}/reflection-probe/status`);
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        setAttackVectorReflection(null);
        setAttackVectorReflectionError(body.message
          || `The reflection status endpoint answered ${res.status}. The counts below are unknown, not zero.`);
        setIsProbingReflection(false);
        probeWasRunning.current = false;
        return;
      }
      const data = normalizeReflectionStatus(await res.json());
      setAttackVectorReflection(data);
      // A run that ended in error reports it here rather than only in a log the operator never
      // opens: a probe that died a third of the way through leaves the rest not_probed, and a
      // not_probed row is an unknown that must not be read as clean.
      setAttackVectorReflectionError(data.run_error || null);
      if (probeWasRunning.current && !data.running) {
        notify('Reflection probe complete',
          `${data.grades.xss_candidate_high ?? 0} raw into HTML, `
          + `${data.grades.xss_candidate_chain ?? 0} needing a chain, `
          + `${data.grades.xss_candidate_low ?? 0} raw into another type.`);
      }
      probeWasRunning.current = data.running;
      // The server is the authority on whether a run is still going, not the click that started
      // it. Reloading the page during a probe would otherwise leave the button enabled and let
      // an operator start a second run against the same target.
      setIsProbingReflection(data.running);
    } catch (err) {
      setAttackVectorReflection(null);
      setAttackVectorReflectionError(`The reflection status could not be read: ${err.message}`);
      setIsProbingReflection(false);
      probeWasRunning.current = false;
    }
  }, [activeTarget, notify]);

  useEffect(() => { loadAttackVectorReflection(); }, [loadAttackVectorReflection]);

  // Polled only while a run is in flight, and KEYED on that flag so the interval is created when a
  // run starts rather than on whatever the flag happened to be when the effect first ran.
  useEffect(() => {
    if (!activeTarget || !isProbingReflection) return undefined;
    const timer = setInterval(() => { loadAttackVectorReflection(); }, 3000);
    return () => clearInterval(timer);
  }, [activeTarget, isProbingReflection, loadAttackVectorReflection]);

  // NO OPTIONS AND NO CONFIRM. There used to be a second button that opted the run in to sending
  // POST and PATCH body probes, with a confirm dialog in front of it, because probing a body field
  // meant writing to the estate. Both are gone: the PASSIVE pass reads a body field out of the
  // request and response the crawl already stored, so Investigate never sends a verb that changes
  // data and there is nothing left to consent to.
  const handleProbeReflection = async () => {
    if (!activeTarget) return;
    setIsProbingReflection(true);
    setAttackVectorReflectionError(null);
    try {
      const res = await targetFetch(`/api/attack-vectors/${activeTarget.id}/reflection-probe`,
        { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        // The server's own sentence, not a replacement for it: it says whether there is nothing to
        // probe, or a run already going and which one, and both are the answer the operator needs.
        const why = data.message || `The reflection probe could not be started (${res.status}).`;
        notify('Reflection probe failed', why, 'warning');
        setAttackVectorReflectionError(why);
        setIsProbingReflection(false);
        return false;
      }
      // The start is ALWAYS asynchronous: the handler inserts the run and returns {run_id, status},
      // and the probing happens in a goroutine. So there is no "finished inside the request" case
      // to handle, and the completion notice belongs to the poll, which is the only thing that sees
      // the run stop. probeWasRunning is set here so the first poll after a fast run still fires it.
      probeWasRunning.current = true;
      // Investigate chains the triage classifiers onto the reflection passes, so a triage run is
      // now expected. Recorded here rather than inferred from the reflection status, because the
      // window in which the chain can fail is exactly the window after the reflection poll stops.
      // Five minutes: the server starts the triage run as soon as the reflection run leaves
      // 'running', so anything slower than that is the chain not happening.
      triageExpectedUntil.current = Date.now() + 5 * 60 * 1000;
      setTriageAwaiting(true);
      await loadAttackVectorReflection();
      await loadTriageRunStatus();
    } catch (err) {
      notify('Reflection probe failed', err.message, 'warning');
      setAttackVectorReflectionError(err.message);
      setIsProbingReflection(false);
      return false;
    }
  };

  // Stopping a run mid-flight. COOPERATIVE on the server: the flag is read before each request, so
  // the verdicts already written survive and the inputs never reached stay not_probed rather than
  // being left to read as clean. Offered because the alternative, once an operator has started a
  // canary run against a live target, is closing the tab and hoping.
  const handleCancelReflectionProbe = async () => {
    if (!activeTarget) return;
    try {
      const res = await targetFetch(`/api/attack-vectors/${activeTarget.id}/reflection-probe/cancel`,
        { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        notify('Cancel failed', data.message || 'No reflection probe is running for this target.',
          'warning');
      }
      await loadAttackVectorReflection();
    } catch (err) {
      notify('Cancel failed', err.message, 'warning');
    }
  };

  // ---------------------------------------------------------------------------------------------
  // THE THIRD PASS OF INVESTIGATE.
  //
  // Investigate runs passive reflection, then active reflection, then the triage classifiers. The
  // first two report through attackVectorReflection above. The third wrote 800 verdict rows, a
  // coverage denominator and a renders_as_clean flag on the measured run and surfaced NONE of it:
  // four server routes existed and nothing in this client called any of them. The operator pressed
  // Investigate, a triage pass ran, and they saw nothing about it.
  //
  // WHY IT POLLS SEPARATELY FROM THE REFLECTION STATUS. The triage run is CHAINED behind the
  // reflection run on the server, so it starts after the reflection poll has already stopped. If
  // this read were folded into loadAttackVectorReflection the classifier pass would run entirely
  // inside the window where nothing is polling, and a long silent run is indistinguishable from a
  // hung one.
  // ---------------------------------------------------------------------------------------------
  const triageWasRunning = useRef(false);
  // When Investigate chained a triage pass that has not appeared yet. Bounded, because a chain
  // that never arrives must say so rather than spin: the server gives up on the reflection run
  // after 90 minutes and does NOT start the triage pass, which leaves this target with no
  // classifier coverage at all. That is the single most important thing this card can report.
  const triageExpectedUntil = useRef(0);
  const [triageAwaiting, setTriageAwaiting] = useState(false);

  const loadTriageRunStatus = useCallback(async () => {
    if (!activeTarget) { setTriageRunStatus(null); setTriageRunError(null); return; }
    try {
      const res = await targetFetch(`/api/triage/${activeTarget.id}/run/status`);
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        setTriageRunStatus(null);
        setTriageRunError(body.message
          || `The triage status endpoint answered ${res.status}. How much of this target the `
            + 'classifiers measured is unknown, which is not the same as clean.');
        return;
      }
      const data = normalizeTriageStatus(await res.json());
      setTriageRunStatus(data);
      setTriageRunError(null);
      if (data.running) {
        setTriageAwaiting(false);
        triageExpectedUntil.current = 0;
      } else if (triageExpectedUntil.current && Date.now() > triageExpectedUntil.current) {
        triageExpectedUntil.current = 0;
        setTriageAwaiting(false);
        setTriageRunError('Investigate finished its reflection passes and no triage run started '
          + 'behind them. No classifier has asked this target anything on this run, which is a gap '
          + 'in coverage and not a clean result.');
      }
      if (triageWasRunning.current && !data.running) {
        const c = data.coverage || {};
        notify('Triage classifiers complete',
          `${Number(c.Positive || 0)} verdict rows fired, ${Number(c.Unknown || 0)} of `
          + `${Number(c.VerdictRows || 0)} are not known. Open the triage coverage to see what was `
          + 'not answered and why.');
      }
      triageWasRunning.current = data.running;
    } catch (err) {
      setTriageRunStatus(null);
      setTriageRunError(`The triage status could not be read: ${err.message}. How much of this `
        + 'target the classifiers measured is unknown, which is not the same as clean.');
    }
  }, [activeTarget, notify]);

  useEffect(() => { loadTriageRunStatus(); }, [loadTriageRunStatus]);

  const triageRunning = !!(triageRunStatus && triageRunStatus.running);
  useEffect(() => {
    if (!activeTarget) return undefined;
    // Polled through the whole of Investigate: while the reflection passes are still going, while
    // the chained triage run has not appeared yet, and while it is running.
    if (!isProbingReflection && !triageAwaiting && !triageRunning) return undefined;
    const timer = setInterval(() => { loadTriageRunStatus(); }, 3000);
    return () => clearInterval(timer);
  }, [activeTarget, isProbingReflection, triageAwaiting, triageRunning, loadTriageRunStatus]);

  // ONE LINE ON THE CARD, in the same strip the reflection progress already uses. Never absent: a
  // target whose classifiers have never run says exactly that, because never having asked is the
  // largest gap in coverage there is and it has no row anywhere else to represent it.
  //
  // While Investigate is still on its reflection passes the PREVIOUS triage run is what the status
  // endpoint returns, and printing its counts there would report an old run's coverage as this
  // one's. So the chained-but-not-started case gets its own sentence.
  const triageLine = (triageAwaiting && !triageRunning)
    ? {
      running: true,
      unknown: true,
      text: 'Investigate is on its reflection passes. The classifier pass has not started yet, so '
        + 'nothing has been measured for this run.',
    }
    : triageCardLine(triageRunStatus);

  const handleStartTriageRun = async () => {
    if (!activeTarget) return null;
    const data = await apiPost(`/api/triage/${activeTarget.id}/run`, {});
    if (activeTargetRef.current?.id === activeTarget.id) await loadTriageRunStatus();
    return data;
  };

  // Cooperative on the server, same as the reflection cancel: every pair the run has not reached
  // is written as UNTESTED with a reason when the loop unwinds. A killed process would leave those
  // rows absent instead, and an absence reads as coverage nobody has.
  const handleCancelTriageRun = async () => {
    if (!activeTarget) return;
    try {
      const res = await targetFetch(`/api/triage/${activeTarget.id}/run/cancel`, { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        notify('Cancel failed', data.message || 'No triage run is running for this target.',
          'warning');
      }
      await loadTriageRunStatus();
    } catch (err) {
      notify('Cancel failed', err.message, 'warning');
    }
  };

  const handleConsolidateAttackVectors = async () => {
    if (!activeTarget) return;
    setIsConsolidatingAttackVectors(true);
    try {
      const res = await targetFetch(`/api/attack-vectors/${activeTarget.id}/consolidate`, { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        notify('Consolidation failed', data.message || 'Attack vectors could not be consolidated.',
          'warning');
        return;
      }
      await loadAttackVectorCounts();
      notify('Attack vectors consolidated', data.summary
        || `${data.total ?? 0} unique vectors across ${data.hosts ?? 0} host(s).`);
    } catch (err) {
      notify('Consolidation failed', err.message, 'warning');
    } finally {
      setIsConsolidatingAttackVectors(false);
    }
  };

  // Declared ABOVE everything that names it. A const arrow referenced from a dependency array before
  // its own declaration is a ReferenceError on every render, which compiles clean and white-screens
  // the whole workflow; this file has been broken that way once already.
  const loadVectorToolStatus = useCallback(async (toolKey) => {
    const category = VECTOR_TOOL_CATEGORY.get(toolKey);
    if (!activeTarget || !category) return;
    try {
      const res = await targetFetch(`/api/${category}/${activeTarget.id}/${toolKey}/status`);
      if (!res.ok) return;
      const data = await res.json();
      setVectorToolStatus((prev) => ({ ...prev, [toolKey]: data }));
    } catch {
      // A status poll that fails leaves the last known numbers on the card, which is better than
      // blanking them: the scan is still running, we just did not hear back this time.
    }
  }, [activeTarget]);

  // Whether to poll at all, derived so the effect below is KEYED on it. Reading this inside the
  // effect instead would mean the effect never re-runs when a scan starts, the interval is never
  // created, and the card sits at 0 of 63 until the operator reopens the page.
  const anyVectorToolRunning = useMemo(
    () => Object.values(vectorToolStatus).some((s) => s?.scan?.status === 'running'),
    [vectorToolStatus],
  );

  // Once on arrival, so the cards carry their eligibility figures before the operator presses
  // anything: 27 of 71 is the fact that makes the Scan button honest.
  useEffect(() => {
    if (!activeTarget) return;
    VECTOR_TOOL_CATEGORY.forEach((_category, key) => loadVectorToolStatus(key));
  }, [activeTarget, loadVectorToolStatus]);

  useEffect(() => {
    if (!activeTarget || !anyVectorToolRunning) return undefined;
    const timer = setInterval(() => {
      VECTOR_TOOL_CATEGORY.forEach((_category, key) => loadVectorToolStatus(key));
    }, 3000);
    return () => clearInterval(timer);
  }, [activeTarget, anyVectorToolRunning, loadVectorToolStatus]);

  const startVectorToolScan = async (tool) => {
    const category = VECTOR_TOOL_CATEGORY.get(tool.key);
    if (!activeTarget || !category) return null;
    const data = await apiPost(`/api/${category}/${activeTarget.id}/${tool.key}/scan`, {});
    if (activeTargetRef.current?.id === activeTarget.id) await loadVectorToolStatus(tool.key);
    return data;
  };

  const handleAttackToolAction = (action, tool) => {
    if (!VECTOR_TOOL_CATEGORY.has(tool.key)) return null;
    if (action === 'Config') {
      setVectorTool(tool);
      setShowVectorConfigModal(true);
      return null;
    }
    if (action === 'Results') {
      setVectorTool(tool);
      setShowVectorResultsModal(true);
      return null;
    }
    return startVectorToolScan(tool);
  };

  const handleAddAttackVectorManually = () => setShowAddAttackVectorModal(true);
  const handleOpenUniqueAttackVectorsModal = () => setShowAttackVectorsModal(true);
  const handleOpenAttackVectorConfigureModal = () => setShowAttackVectorConfigureModal(true);
  const handleOpenPointersModal = () => setShowPointersModal(true);
  const handleOpenFlowConfigureModal = () => setShowFlowConfigureModal(true);
  // Same rule as the repeater below: opened from its own button there is no handover, so the id left
  // behind by the last "Edit as flow" is cleared first rather than silently reopening that flow.
  const handleOpenRequestFlowBuilderModal = () => {
    setBuilderInitialFlowId(null);
    setShowRequestFlowBuilderModal(true);
  };
  // Opened from its own button, so there is no handover: the pending id is cleared first, otherwise
  // the id left behind by the last flow-view handover would be loaded again by a button that says
  // nothing about it.
  const handleOpenReplayRequestsModal = () => {
    setRepeaterCaptureId(null);
    setRepeaterRawRequest(null);
    setShowReplayRequestsModal(true);
  };
  const handleOpenRequestFlowsModal = () => setShowRequestFlowsModal(true);

  // The handover, and the reason the tabbed modal was split. RequestFlowsModal calls this with the
  // capture id of the node the operator selected; this closes the flow view, records the id and opens
  // the repeater. All three in ONE commit, so ReplayRequestsModal mounts with show and
  // initialCaptureId already set and its open effect hands the id straight to the pane. Setting the
  // id after the open would be a commit where the repeater is showing with nothing to load.
  //
  // String() because the id ends up in a URL. The repeater treats an unchanged prop as "already
  // loaded", so re-arming after a repeat handover of the same request is its job, not this one's.
  const handleOpenCaptureInRepeater = (captureId) => {
    if (!captureId) return;
    setShowRequestFlowsModal(false);
    setRepeaterRawRequest(null);
    setRepeaterCaptureId(String(captureId));
    setShowReplayRequestsModal(true);
  };

  // The third handover, and the only one that carries bytes instead of an id.
  //
  // A tool finding's request is not in the crawl corpus. The scanner either recorded bytes the crawl
  // never saw or the framework composed them from the attack vector, and in both cases there is no
  // capture row to point at and never will be. So the bytes themselves travel, and the repeater grew
  // a second entry point to receive them.
  //
  // Same one-commit rule as the two handovers above, for the same reason: the results modal closes,
  // the payload is recorded and the repeater opens together, so ReplayRequestsModal mounts with show
  // and initialRawRequest already set. Setting the payload after the open is a commit where the
  // repeater is on screen with an empty editor.
  //
  // A NEW OBJECT EVERY TIME. The intent is that re-sending the same finding is a second handover
  // rather than a prop that happens not to have changed.
  //
  // MEASURED CORRECTION: the repeater does NOT currently arm on this object's identity. It memoises
  // the incoming payload on its VALUES, so a fresh object with identical bytes collapses to the
  // cached one and the re-arm never fires. An earlier version of this comment claimed the identity
  // was what made a repeat press work; that was false and is corrected here rather than quietly
  // deleted, because it was the reason nobody looked.
  //
  // It costs nothing today: the repeater is fullscreen, so closing it unmounts the pane and clears
  // the pending handover, and every press is therefore a first one. The fresh object is kept because
  // it is free and because it is half of the eventual fix. The other half is a nonce - a counter
  // bumped per press and carried in the payload - which is what should be added if the results modal
  // and the repeater ever become open-at-once. Identity keying in the repeater is NOT the fix: it
  // was tried and it re-broke the rule that switching scope target drops the handover.
  //
  // It does not send anything. The repeater loads it and waits.
  const handleOpenRawRequestInRepeater = (payload) => {
    const bytes = payload && typeof payload.raw_request === 'string' ? payload.raw_request : '';
    if (bytes.trim() === '') return;
    setShowVectorResultsModal(false);
    setRepeaterCaptureId(null);
    setRepeaterRawRequest({
      raw_request: bytes,
      base_url: payload.base_url ? String(payload.base_url) : '',
      label: payload.label ? String(payload.label) : '',
    });
    setShowReplayRequestsModal(true);
  };
  // The second handover, and the bridge from a detected flow to a branching one. RequestFlowsModal
  // creates the built flow (POST /request-flow-builder/{target}/from-flow) and calls this with the
  // new flow's id; this closes the flow view and opens the builder ALREADY LOOKING AT IT. Without
  // it the operator is told a flow was built somewhere and left to go and find it, which is the
  // friction the "Edit as flow" button exists to remove.
  //
  // All three set in one commit, for the same reason as the repeater handover above: the builder
  // must mount with show and initialFlowId already set, or its open effect runs once with no id and
  // resets the selection it was handed.
  const handleEditDetectedFlowAsFlow = (flowId) => {
    if (!flowId) return;
    setShowRequestFlowsModal(false);
    setBuilderInitialFlowId(String(flowId));
    setShowRequestFlowBuilderModal(true);
  };
  // The four Authentication buttons. Each close refreshes the counts on the card, because every one
  // of these modals can change them and a stale card is how an operator concludes nothing happened.
  const handleOpenRecordAuthFlowsModal = () => setShowRecordAuthFlowsModal(true);
  const handleCloseRecordAuthFlowsModal = () => {
    setShowRecordAuthFlowsModal(false); fetchAuthFlowCounts(); fetchSessionTokenCounts();
  };
  const handleOpenManualAuthFlowModal = () => setShowManualAuthFlowModal(true);
  const handleCloseManualAuthFlowModal = () => {
    setShowManualAuthFlowModal(false); fetchAuthFlowCounts();
  };
  const handleOpenManageSessionsModal = () => setShowManageSessionsModal(true);
  const handleCloseManageSessionsModal = () => {
    setShowManageSessionsModal(false); fetchSessionTokenCounts();
  };
  const handleOpenRefreshSessionModal = () => setShowRefreshSessionModal(true);
  const handleCloseRefreshSessionModal = () => {
    setShowRefreshSessionModal(false); fetchSessionTokenCounts();
  };
  // Investigate sits between Manage Sessions and Refresh Session because that is the order the
  // work happens in: define the credential, find out what it is and how long it lives, then renew
  // it when it dies. Closing it re-reads the card, since a re-measure changes the TTL tile.
  const handleOpenSessionInvestigateModal = () => setShowSessionInvestigateModal(true);
  const handleCloseSessionInvestigateModal = () => {
    setShowSessionInvestigateModal(false); fetchSessionTokenCounts();
  };
  const handleOpenClientIdentityModal = () => setShowClientIdentityPatternsModal(true);
  const handleCloseClientIdentityModal = () => { setShowClientIdentityPatternsModal(false); fetchAuthzCounts(); };
  // Possible IDOR Targets = saved client identifiers; Possible ACV Targets is a placeholder until the
  // access-control (Policy/Role/Discretionary) work lands.
  const fetchAuthzCounts = async (targetId) => {
    const id = targetId || (activeTarget && activeTarget.id);
    if (!id) { setAuthzCounts({ patterns: 0, parameter: 0, rules: 0, forbidden: 0 }); return; }
    try {
      const res = await targetFetch(`/api/authz/summary/${id}`);
      if (!res.ok) return;
      const d = await res.json();
      const ip = d.identity_patterns || {};
      const pol = d.policy || {};
      const rbac = d.rbac || {};
      const dac = d.dac || {};
      setAuthzCounts({
        patterns: ip.total || 0,
        parameter: ip.parameter || 0,
        // One number for "rules modelled" across the three access-control schemes, because the
        // card has room for one and the operator cares whether the model exists at all, not
        // whether it happens to live in the policy tab or the role tab.
        rules: (pol.permissions || 0) + (rbac.roles || 0) * (rbac.actions || 0) + (dac.levels || 0),
        forbidden: rbac.forbidden_cells || 0,
      });
    } catch (error) { console.error('Error fetching authorization counts:', error); }
  };
  // Each close refreshes the card, because every one of these modals changes the counts on it.
  const handleOpenPolicyAccessModal = () => setShowPolicyAccessModal(true);
  const handleClosePolicyAccessModal = () => { setShowPolicyAccessModal(false); fetchAuthzCounts(); };
  const handleOpenRoleAccessModal = () => setShowRoleAccessModal(true);
  const handleCloseRoleAccessModal = () => { setShowRoleAccessModal(false); fetchAuthzCounts(); };
  const handleOpenDiscretionaryAccessModal = () => setShowDiscretionaryAccessModal(true);
  const handleCloseDiscretionaryAccessModal = () => {
    setShowDiscretionaryAccessModal(false); fetchAuthzCounts();
  };
  const handleHeaderCookieAction = (action) => {
    // Placeholder - Header/Cookie Enumeration (fuzzing, investigate, results) will be built here soon.
    console.log('[Header/Cookie Enumeration] action:', action);
  };
  // Per-category count of documented auth flows for the active target, shown on the Authentication card.
  const fetchAuthFlowCounts = async (targetId) => {
    const id = targetId || (activeTarget && activeTarget.id);
    if (!id) {
      setAuthFlowCounts({ register: 0, login: 0, mfa_otp: 0, magic_link: 0, reset: 0, total: 0, recorded: 0 });
      return;
    }
    try {
      const res = await targetFetch(`/api/auth-flows/${id}`);
      if (res.ok) {
        const data = await res.json();
        const counts = { register: 0, login: 0, mfa_otp: 0, magic_link: 0, reset: 0, total: 0, recorded: 0 };
        if (Array.isArray(data)) {
          data.forEach((f) => {
            if (counts[f.category] !== undefined) counts[f.category] += 1;
            counts.total += 1;
            // Where the flow came from decides whether it can be trusted to replay: a recorded
            // flow is what the browser really did, a manual one is what somebody typed.
            if (f.source === 'recorded') counts.recorded += 1;
          });
        }
        setAuthFlowCounts(counts);
      }
    } catch (error) { console.error('Error fetching auth flow counts:', error); }
  };

  const fetchSessionTokenCounts = async (targetId) => {
    const id = targetId || (activeTarget && activeTarget.id);
    if (!id) {
      setSessionTokenCounts({ total: 0, active: 0, expired: 0 });
      setSessionTtl(summariseSessionTtl(null));
      return;
    }
    // ONE CALL, TO THE CHARACTERISATION ENDPOINT, AND NOT TO THE TOKEN LIST. Both the counts and
    // the Session TTL tile come out of the same payload, which is a projection with no field for a
    // credential value at all. The card used to fetch the token list as well, purely for a length
    // and a filter, and that list carried every credential on this target into the page and into
    // any HAR the operator saved. counts.total and counts.active are the same two numbers.
    //
    // A FAILURE IS NOT A ZERO. It leaves the counts and the tile alone at whatever the last read
    // said and the tile reading UNKNOWN, because "0 session tokens" is a statement of fact and a
    // failed fetch is not in a position to make one.
    try {
      const res = await targetFetch(`/api/session-tokens/target/${id}/investigate`);
      if (res.ok) {
        const report = await res.json();
        const counts = (report && report.counts) || {};
        setSessionTokenCounts({
          total: Number.isFinite(counts.total) ? counts.total : 0,
          active: Number.isFinite(counts.active) ? counts.active : 0,
          expired: Number.isFinite(counts.expired) ? counts.expired : 0,
        });
        setSessionTtl(summariseSessionTtl(report));
      } else {
        setSessionTtl(summariseSessionTtl(null));
      }
    } catch (error) {
      console.error('Error characterising session credentials:', error);
      setSessionTtl(summariseSessionTtl(null));
    }
  };
  // Count how many threat-model items have actually been filled out for the active target, so the
  // STRIDE card can surface real progress instead of a static legend.
  const fetchThreatModelCounts = async (targetId) => {
    const id = targetId || (activeTarget && activeTarget.id);
    if (!id) {
      setThreatModelCounts({ questions: 0, mechanisms: 0, notableObjects: 0, securityControls: 0 });
      return;
    }
    const counts = { questions: 0, mechanisms: 0, notableObjects: 0, securityControls: 0 };
    try {
      const res = await targetFetch(`/api/application-questions/${id}/answers`);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) counts.questions = new Set(data.map((a) => a.question)).size;
      }
    } catch (error) { console.error('Error fetching application questions count:', error); }
    try {
      const res = await targetFetch(`/api/mechanisms/${id}/examples`);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) counts.mechanisms = new Set(data.map((m) => m.mechanism)).size;
      }
    } catch (error) { console.error('Error fetching mechanisms count:', error); }
    try {
      const res = await targetFetch(`/api/notable-objects/${id}`);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) counts.notableObjects = data.length;
      }
    } catch (error) { console.error('Error fetching notable objects count:', error); }
    try {
      const res = await targetFetch(`/api/security-controls/${id}/notes`);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) counts.securityControls = new Set(data.map((c) => c.control_name)).size;
      }
    } catch (error) { console.error('Error fetching security controls count:', error); }
    setThreatModelCounts(counts);
  };
  // steps and security_controls are stored as JSON TEXT and come back from the API as strings, so
  // they are parsed once here rather than in the render. A row whose JSON is malformed keeps the
  // rest of the threat: losing a whole finding because one column will not parse is worse than
  // showing it with an empty step list.
  const parseThreatJSON = (value, fallback) => {
    if (!value) return fallback;
    if (Array.isArray(value)) return value;
    try {
      const parsed = JSON.parse(value);
      return Array.isArray(parsed) ? parsed : fallback;
    } catch (error) {
      console.error('Error parsing threat model JSON column:', error);
      return fallback;
    }
  };
  // threatModelResults is keyed by STRIDE category, so the total is the sum of the six buckets.
  const threatModelResultCount = Object.values(threatModelResults || {})
    .reduce((total, list) => total + (Array.isArray(list) ? list.length : 0), 0);
  // Refreshed on target change and after a Configure save, because changing the selection is the
  // one action that moves this number.
  const fetchArchiveHostCounts = async (targetId) => {
    const id = targetId || (activeTarget && activeTarget.id);
    if (!id || (!targetId && activeTarget?.type !== 'URL')) {
      setArchiveHostCounts({ waybackurls: null, gau: null, katana: null, gospider: null });
      return;
    }
    const next = {};
    await Promise.all(['waybackurls', 'gau', 'katana', 'gospider'].map(async (tool) => {
      try {
        const res = await targetFetch(`/api/scan-hosts/${tool}/${id}`);
        if (!res.ok) { next[tool] = null; return; }
        const data = await res.json();
        next[tool] = { selected: data.selected_count ?? 0, total: data.total ?? 0 };
      } catch (error) {
        // A target with no host list yet is normal, not an error worth surfacing on a card.
        next[tool] = null;
      }
    }));
    setArchiveHostCounts(next);

    try {
      const res = await targetFetch(`/api/linkfinder-js-files/${id}`);
      setLinkFinderJS(res.ok ? await res.json() : null);
    } catch (error) {
      setLinkFinderJS(null);
    }

    try {
      const res = await targetFetch(`/api/tool-endpoint-counts/${id}`);
      setToolEndpointCounts(res.ok ? await res.json() : {});
    } catch (error) {
      setToolEndpointCounts({});
    }
  };

  const fetchThreatModelResults = async (targetId) => {
    const id = targetId || (activeTarget && activeTarget.id);
    if (!id) {
      setThreatModelResults({});
      return;
    }
    try {
      const res = await targetFetch(`/api/threat-model/${id}`);
      if (!res.ok) throw new Error(`threat model request failed: ${res.status}`);
      const data = await res.json();
      const grouped = {};
      if (Array.isArray(data)) {
        data.forEach((threat) => {
          const key = threat.category;
          if (!key) return;
          if (!grouped[key]) grouped[key] = [];
          grouped[key].push({
            ...threat,
            steps: parseThreatJSON(threat.steps, []),
            security_controls: parseThreatJSON(threat.security_controls, []),
          });
        });
      }
      setThreatModelResults(grouped);
    } catch (error) {
      console.error('Error fetching threat model results:', error);
      setThreatModelResults({});
    }
  };
  // Flips one threat between untested, validated, rejected and not_enough_info. This goes to its own
  // route rather than the normal PUT, because that one replaces every column and demands category and
  // url: marking a threat tested is a one-field change and should not risk rewriting prose the click
  // never read. The function itself is value-agnostic - it sends whatever the button passed - so the
  // set of legal statuses lives in THREAT_TEST_STATUS and in the server's own validator, not here.
  const handleSetThreatTestStatus = async (threatId, testStatus) => {
    if (!threatId) return;
    try {
      const res = await fetch(`/api/threat-model/${threatId}/test-status`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ test_status: testStatus }),
      });
      if (!res.ok) throw new Error(`set test status failed: ${res.status}`);
      // Patch the one row in place instead of refetching the whole model. The accordion is
      // uncontrolled, so a refetch here would collapse every open item the operator was reading.
      setThreatModelResults((prev) => {
        const next = {};
        Object.keys(prev).forEach((key) => {
          next[key] = prev[key].map((t) => (
            t.id === threatId ? { ...t, test_status: testStatus } : t
          ));
        });
        return next;
      });
    } catch (error) {
      console.error('Error setting threat test status:', error);
    }
  };

  // Read one threat's notes, and only that threat's.
  //
  // WRITES ONLY THAT THREAT'S SLOT in every map, so two threats opened at once cannot overwrite each
  // other's list, error or spinner.
  //
  // A FAILURE DOES NOT MARK THE SLOT LOADED. The notes block falls through to "No notes on this
  // threat yet" when it is loaded and the list is empty, and a failed read reaching that branch would
  // tell the operator this threat has no notes when what actually happened is that nobody knows. It
  // stays unloaded with the reason recorded, which also means re-opening the block retries.
  const fetchThreatNotes = async (threatId) => {
    const key = String(threatId || '');
    if (!key) return null;
    setThreatNotesLoading((prev) => ({ ...prev, [key]: true }));
    try {
      // /api/ and not /threat-notes/: nginx is what strips the prefix on the way to the API.
      const res = await fetch(`/api/threat-notes/${key}`);
      if (!res.ok) throw new Error(`threat notes request failed: ${res.status}`);
      const data = await res.json();
      const rows = Array.isArray(data && data.notes) ? data.notes : [];
      setThreatNotesByThreat((prev) => ({ ...prev, [key]: rows }));
      setThreatNotesError((prev) => ({ ...prev, [key]: '' }));
      setThreatNotesLoaded((prev) => ({ ...prev, [key]: true }));
      return rows;
    } catch (error) {
      console.error('Error fetching threat notes:', error);
      setThreatNotesByThreat((prev) => ({ ...prev, [key]: [] }));
      setThreatNotesError((prev) => ({ ...prev, [key]: error.message || 'request failed' }));
      setThreatNotesLoaded((prev) => ({ ...prev, [key]: false }));
      return null;
    } finally {
      setThreatNotesLoading((prev) => ({ ...prev, [key]: false }));
    }
  };

  // One writer behind all three note mutations, because all three end the same way.
  //
  // ON SUCCESS THAT THREAT'S NOTES ARE RE-READ, not patched in place. The list is ordered by
  // updated_at and every write moves the row that was touched, so a local patch would show an order
  // the server does not hold; and the PUT is preserve-on-omit, so what came back from a partial edit
  // is the only thing that says what is actually stored.
  //
  // NOTHING HERE REFETCHES THE THREAT MODEL, ever. fetchThreatModelResults replaces every threat
  // object, which collapses every accordion item the operator had open - the same reason
  // handleSetThreatTestStatus patches one row instead of refetching. Being dumped out of the threat
  // you were mid-way through annotating is a worse outcome than the save failing.
  //
  // Returns true when the server accepted it, so the editor knows whether it may throw the draft
  // away. It must not clear on a failure: that would destroy the paragraph the operator just typed
  // because a request came back 500.
  const runThreatNoteWrite = async (threatId, failureText, send) => {
    const key = String(threatId || '');
    if (!key) return false;
    setThreatNotesBusyId(key);
    setThreatNotesActionError(null);
    try {
      const res = await send();
      // THE BODY IS READ AS TEXT, AND ONLY ON FAILURE. The threat-note handlers refuse through Go's
      // http.Error, which writes text/plain, so res.json() rejects on every refusal and the sentence
      // that says what to do about it - "No threat with that id exists.", "title is required and
      // cannot be only whitespace." - was being thrown away and replaced by the bare status code.
      // The rest of this file already reads response.text() for exactly this reason. JSON is still
      // parsed when a handler does send some, so a {message} body never reaches the operator as raw
      // braces. Reading only on failure also means a DELETE that answers 204 with no body at all is
      // never parsed, and a body can only be consumed once.
      if (!res.ok) {
        const raw = (await res.text().catch(() => '')).trim();
        let message = raw;
        try {
          const parsed = JSON.parse(raw);
          if (parsed && typeof parsed === 'object') {
            message = parsed.message || parsed.error || raw;
          }
        } catch (notJSON) {
          // The normal case here: raw is already the server's sentence.
        }
        throw new Error(message || `request failed: ${res.status}`);
      }
      await fetchThreatNotes(key);
      return true;
    } catch (error) {
      console.error('Error writing threat note:', error);
      // Which action failed, because "could not delete that note" over a save the operator just
      // clicked sends them looking for the wrong problem.
      setThreatNotesActionError({ threat_id: key, message: `${failureText}: ${error.message}` });
      return false;
    } finally {
      setThreatNotesBusyId('');
    }
  };

  const createThreatNote = (threatId, title, content) => runThreatNoteWrite(
    threatId,
    'Could not add that note',
    () => fetch('/api/threat-notes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ threat_id: threatId, title, content }),
    }),
  );

  // `fields` carries ONLY what the editor changed. The server's PUT is COALESCE-guarded, so an
  // omitted key is preserved rather than blanked - which is what makes it safe to send a title on its
  // own. An explicit empty content is still an honoured blanking, so the two cases stay distinct.
  const updateThreatNote = (threatId, noteId, fields) => runThreatNoteWrite(
    threatId,
    'Could not save that note',
    () => fetch(`/api/threat-notes/${noteId}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(fields || {}),
    }),
  );

  const deleteThreatNote = (threatId, noteId) => runThreatNoteWrite(
    threatId,
    'Could not delete that note',
    () => fetch(`/api/threat-notes/${noteId}`, { method: 'DELETE' }),
  );

  // Every flow->threat mapping on the target, in ONE request for the whole section.
  //
  // A FAILED READ EMPTIES THE LIST AND RECORDS WHY. Keeping the previous links on screen after a
  // failed re-read is the one outcome that must not happen: the point of re-reading is that the
  // screen agrees with the server, and stale rows would silently claim mappings that may no longer
  // exist. The error travels down to the threats so they say "unknown" rather than "none".
  //
  // RETURNS THE ROWS, or null when the read failed. Rendering only needs the state, but a WRITE needs
  // the answer itself: the create endpoint is an upsert that overwrites the note, so before writing
  // one this has to establish what is actually stored. null and [] are kept apart on purpose - "no
  // mappings" and "could not find out" license completely different next moves.
  const fetchThreatFlowLinks = async (targetId) => {
    const id = targetId || (activeTarget && activeTarget.id);
    if (!id) {
      setThreatFlowLinks([]);
      setThreatFlowLinksError('');
      return [];
    }
    try {
      const res = await targetFetch(`/api/flow-threat-links/${id}`);
      if (!res.ok) throw new Error(`flow-threat links request failed: ${res.status}`);
      const data = await res.json();
      const rows = Array.isArray(data && data.links) ? data.links : [];
      setThreatFlowLinks(rows);
      setThreatFlowLinksError('');
      return rows;
    } catch (error) {
      console.error('Error fetching flow-threat links:', error);
      setThreatFlowLinks([]);
      setThreatFlowLinksError(error.message || 'request failed');
      return null;
    }
  };

  // The flows a link can point at, fetched once for the whole section.
  //
  // WHY THE FLOW LIST IS FETCHED AT ALL when the links endpoint carries flow_name: because a name is
  // not an identification. GetFlowThreatLinks now fills flow_name for both kinds, but on this target
  // 46 of the 49 flows are unnamed and every one of them resolves to the same placeholder,
  // "(Automated Flow Detected)" - and measured against the running API on 2026-09-09 a link to a
  // BUILT flow still came back with no flow_name at all, that handler change being newer than the
  // deployed binary. The flow list is the only place the request line, host, size and start time
  // live, and those are what make one flow recognisable from another.
  const fetchThreatFlowChoices = async (targetId) => {
    const id = targetId || (activeTarget && activeTarget.id);
    if (!id) {
      setThreatFlowChoices([]);
      setThreatFlowChoicesTotal(0);
      setThreatFlowChoicesError('');
      return;
    }
    setThreatFlowChoicesLoading(true);
    try {
      const res = await targetFetch(`/api/replay-request/${id}/flows?limit=${THREAT_FLOW_LIMIT}`);
      if (!res.ok) throw new Error(`flow list request failed: ${res.status}`);
      const data = await res.json();
      const rows = Array.isArray(data && data.flows) ? data.flows : [];
      setThreatFlowChoices(rows);
      // The server's own total when it sends one, so the picker can admit it is showing a subset.
      setThreatFlowChoicesTotal(
        Number.isFinite(Number(data && data.total)) ? Number(data.total) : rows.length
      );
      setThreatFlowChoicesError('');
    } catch (error) {
      console.error('Error fetching flows for threat mapping:', error);
      setThreatFlowChoices([]);
      setThreatFlowChoicesTotal(0);
      setThreatFlowChoicesError(error.message || 'request failed');
    } finally {
      setThreatFlowChoicesLoading(false);
    }
  };

  // Create, re-note or remove one mapping. Every direction is the same POST; `remove` picks the
  // delete, and `note` is the operator's record of WHY this flow demonstrates this threat.
  //
  // ON SUCCESS THE LINKS ARE RE-READ, not patched in place. The create is an upsert and the delete
  // reports rows affected, so a re-read is the only thing that proves what is actually stored. Only
  // the LINKS are re-read: refetching the threat model would replace every threat object and
  // collapse every accordion item the operator had open, which is why handleSetThreatTestStatus
  // patches instead.
  //
  // THE CREATE IS AN UPSERT THAT OVERWRITES THE NOTE. SetFlowThreatLink does
  // `ON CONFLICT (threat_id, flow_id) DO UPDATE SET note = EXCLUDED.note`, so a POST that omits the
  // note does not leave the stored one alone - it replaces it with an empty string. Measured against
  // the live API: a link holding "TAB-B-NOTE-worth-keeping" came back with no note at all after one
  // note-less POST. That makes "map this flow" a destructive write against a mapping that already
  // exists.
  //
  // RESOLVING THE NOTE FROM LOCAL STATE DOES NOT FIX IT, and the reason is worth keeping because the
  // fix that does not work looks exactly like the fix that does. The picker only ever offers flows
  // that are NOT in `links` (ThreatFlowLinks filters `freeFlows` by `linkedIds`), so the one and only
  // way a create can land on an existing row is when local state does not know that row exists - a
  // second tab, or a list read before the other write. In precisely that case a local lookup finds
  // nothing and resolves to '', which is the wipe it was meant to prevent. It could never preserve a
  // note, because it only ran when the note was not in hand.
  //
  // So the note is resolved from a FRESH READ instead, and an existing mapping is left ALONE: the
  // operator asked for this flow to be mapped to this threat, it already is, and there is nothing to
  // write. If that read fails the write is abandoned rather than guessed at - "I could not check"
  // must not resolve to "overwrite it with nothing".
  //
  // A race remains between the read and the POST. It cannot be closed from here: only a server that
  // treats an absent note as UNCHANGED (a nullable note, or a PATCH that writes just the note) can
  // close it, and until then every client has to do this dance.
  //
  // Returns true when the server accepted it, so the picker knows whether to clear the choice.
  const setThreatFlowLink = async (threatId, flowId, remove, note) => {
    const id = activeTarget && activeTarget.id;
    if (!id || !threatId || !flowId) return false;
    setThreatFlowBusyId(String(threatId));
    setThreatFlowActionError(null);
    try {
      const body = { threat_id: threatId, flow_id: flowId };
      if (remove) body.remove = true;
      else if (typeof note === 'string') body.note = note;
      else {
        const action = linkWriteAction(await fetchThreatFlowLinks(id), threatId, flowId);
        if (action === 'unknown') {
          throw new Error('the existing mappings could not be read, so a note already on this '
            + 'mapping would have been overwritten');
        }
        // Already mapped. Re-sending it could only ever change the note, and nobody asked to.
        if (action === 'skip') return true;
        body.note = '';
      }
      const res = await targetFetch(`/api/flow-threat-links/${id}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        throw new Error((data && (data.message || data.error)) || `request failed: ${res.status}`);
      }
      await fetchThreatFlowLinks(id);
      return true;
    } catch (error) {
      console.error('Error setting flow-threat link:', error);
      // Which action failed, because "could not map that flow" over a note the operator just typed
      // would send them looking for the wrong problem.
      let what = 'Could not map that flow';
      if (remove) what = 'Could not remove that mapping';
      else if (typeof note === 'string') what = 'Could not save that note';
      setThreatFlowActionError({
        threat_id: String(threatId),
        message: `${what}: ${error.message}`,
      });
      return false;
    } finally {
      setThreatFlowBusyId('');
    }
  };

  // The links, grouped by threat once for the whole section rather than filtered inside each of the
  // 33 accordion bodies, which would be a full scan of the list per threat on every render.
  const threatFlowLinksByThreat = useMemo(() => {
    const grouped = {};
    (threatFlowLinks || []).forEach((link) => {
      const key = String(link && link.threat_id);
      if (!key) return;
      if (!grouped[key]) grouped[key] = [];
      grouped[key].push(link);
    });
    return grouped;
  }, [threatFlowLinks]);

  // Flow summaries by id, so a linked flow resolves to its name, request line, host and size in one
  // lookup instead of a scan of 49 rows per link.
  const threatFlowChoicesById = useMemo(() => {
    const byId = {};
    (threatFlowChoices || []).forEach((flow) => {
      if (flow && flow.id) byId[String(flow.id)] = flow;
    });
    return byId;
  }, [threatFlowChoices]);

  useEffect(() => {
    fetchThreatModelCounts();
    fetchThreatModelResults();
    fetchThreatFlowLinks();
    fetchThreatFlowChoices();
    fetchArchiveHostCounts();
    // The note maps are CLEARED and deliberately not prefetched. They are keyed by threat id and the
    // new target has entirely different threats, so anything left behind is a dead slot at best; the
    // reason it is not refilled here is that filling it means one request per threat. Each block
    // fetches its own notes the first time it is opened.
    setThreatNotesByThreat({});
    setThreatNotesLoaded({});
    setThreatNotesLoading({});
    setThreatNotesError({});
    setThreatNotesActionError(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTarget]);
  useEffect(() => {
    setHeaderCookieCounts({ hidden_headers: 0, hidden_cookies: 0, client_side: 0, server_side: 0 });
    fetchAuthzCounts();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTarget]);
  useEffect(() => {
    fetchAuthFlowCounts();
    fetchSessionTokenCounts();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTarget]);
  const handleOpenFFUFConfigModal = () => setShowFFUFConfigModal(true);
  const handleCloseFFUFConfigModal = () => setShowFFUFConfigModal(false);
  const handleOpenFFUFSettingsModal = () => setShowFFUFSettingsModal(true);
  const handleCloseFFUFSettingsModal = () => setShowFFUFSettingsModal(false);

  useEffect(() => {
    if (activeTarget) {
      monitorGitHubReconScanStatus(
        activeTarget,
        setGitHubReconScans,
        setMostRecentGitHubReconScan,
        setIsGitHubReconScanning,
        setMostRecentGitHubReconScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorShodanCompanyScanStatus(
        activeTarget,
        setShodanCompanyScans,
        setMostRecentShodanCompanyScan,
        setIsShodanCompanyScanning,
        setMostRecentShodanCompanyScanStatus
      );
    }
  }, [activeTarget]);

  useEffect(() => {
    if (activeTarget) {
      monitorKatanaCompanyScanStatus(
        activeTarget,
        setKatanaCompanyScans,
        setMostRecentKatanaCompanyScan,
        setIsKatanaCompanyScanning,
        setMostRecentKatanaCompanyScanStatus,
        setKatanaCompanyCloudAssets
      );
    }
  }, [activeTarget]);

  const handleDomainsDeleted = async () => {
    if (activeTarget) {
      try {
        // Refresh individual tool scan data to update domain counts on cards

        // The Trim window also deletes network ranges, and the server takes what was trimmed
        // out of both consolidated lists.
        fetchAmassIntelScans(activeTarget, setAmassIntelScans, setMostRecentAmassIntelScan, setMostRecentAmassIntelScanStatus, setAmassIntelNetworkRanges);
        fetchMetabigorCompanyScans(activeTarget, setMetabigorCompanyScans, setMostRecentMetabigorCompanyScan, setMostRecentMetabigorCompanyScanStatus, setMetabigorNetworkRanges);
        fetchConsolidatedNetworkRanges(activeTarget, setConsolidatedNetworkRanges, setConsolidatedNetworkRangesCount);
        fetchConsolidatedCompanyDomains(activeTarget, setConsolidatedCompanyDomains, setConsolidatedCompanyDomainsCount);

        // Refresh Google Dorking domains
        await fetchGoogleDorkingDomains();
        
        // Refresh Reverse Whois domains  
        await fetchReverseWhoisDomains();
        
        // Refresh CTL Company scans
        monitorCTLCompanyScanStatus(
          activeTarget,
          setCTLCompanyScans,
          setMostRecentCTLCompanyScan,
          setIsCTLCompanyScanning,
          setMostRecentCTLCompanyScanStatus
        );
        
        // Refresh SecurityTrails Company scans
        monitorSecurityTrailsCompanyScanStatus(
          activeTarget,
          setSecurityTrailsCompanyScans,
          setMostRecentSecurityTrailsCompanyScan,
          setIsSecurityTrailsCompanyScanning,
          setMostRecentSecurityTrailsCompanyScanStatus
        );
        
        // Refresh Censys Company scans
        monitorCensysCompanyScanStatus(
          activeTarget,
          setCensysCompanyScans,
          setMostRecentCensysCompanyScan,
          setIsCensysCompanyScanning,
          setMostRecentCensysCompanyScanStatus
        );
        
        // Refresh GitHub Recon scans
        monitorGitHubReconScanStatus(
          activeTarget,
          setGitHubReconScans,
          setMostRecentGitHubReconScan,
          setIsGitHubReconScanning,
          setMostRecentGitHubReconScanStatus
        );
        
        // Refresh Shodan Company scans
        monitorShodanCompanyScanStatus(
          activeTarget,
          setShodanCompanyScans,
          setMostRecentShodanCompanyScan,
          setIsShodanCompanyScanning,
          setMostRecentShodanCompanyScanStatus
        );
        
        // Refresh DNSx Company scans
        const fetchDNSxCompanyScansRefresh = async () => {
          try {
            const response = await targetFetch(
              `/api/scopetarget/${activeTarget.id}/scans/dnsx-company`
            );
            if (!response.ok) {
              throw new Error('Failed to fetch DNSx Company scans');
            }
            const scans = await response.json();
            if (Array.isArray(scans)) {
              setDnsxCompanyScans(scans);
              if (scans.length > 0) {
                const mostRecentScan = scans[0];
                setMostRecentDNSxCompanyScan(mostRecentScan);
                setMostRecentDNSxCompanyScanStatus(mostRecentScan.status);
              }
            }
          } catch (error) {
            console.error('[DNSX-COMPANY] Error refreshing scans:', error);
          }
        };
        fetchDNSxCompanyScansRefresh();
        
        // Refresh Katana Company scans
        const fetchKatanaCompanyScansRefresh = async () => {
          try {
            const response = await targetFetch(
              `/api/scopetarget/${activeTarget.id}/scans/katana-company`
            );
            if (!response.ok) {
              throw new Error('Failed to fetch Katana Company scans');
            }
            const scans = await response.json();
            if (Array.isArray(scans)) {
              setKatanaCompanyScans(scans);
              if (scans.length > 0) {
                const mostRecentScan = scans[0];
                setMostRecentKatanaCompanyScan(mostRecentScan);
                setMostRecentKatanaCompanyScanStatus(mostRecentScan.status);
                
                // Fetch accumulated cloud assets for the card count
                try {
                  const assetsResponse = await targetFetch(
                    `/api/katana-company/target/${activeTarget.id}/cloud-assets`
                  );
                  if (assetsResponse.ok) {
                    const assets = await assetsResponse.json();
                    setKatanaCompanyCloudAssets(assets || []);
                  } else {
                    setKatanaCompanyCloudAssets([]);
                  }
                } catch (error) {
                  console.error('[KATANA-COMPANY] Error fetching cloud assets:', error);
                  setKatanaCompanyCloudAssets([]);
                }
              } else {
                setKatanaCompanyCloudAssets([]);
              }
            }
          } catch (error) {
            console.error('[KATANA-COMPANY] Error refreshing scans:', error);
          }
        };
        fetchKatanaCompanyScansRefresh();
        
      } catch (error) {
        console.error('Error refreshing individual tool scan data after deletion:', error);
      }
    }
  };

  const handleCloseDNSxConfigModal = () => setShowDNSxConfigModal(false);
  const handleOpenDNSxConfigModal = () => setShowDNSxConfigModal(true);

  const handleDNSxConfigSave = async (config) => {
    if (activeTargetRef.current?.id !== activeTarget?.id) return;
    if (config && config.domains) {
      setDnsxSelectedDomainsCount(config.domains.length);
    }
    // Reload the complete config to recalculate wildcard domains count
    loadDNSxConfig();
  };

  const loadDNSxConfig = async () => {
    if (!activeTarget?.id) return;

    try {
      const response = await targetFetch(
        `/api/dnsx-config/${activeTarget.id}`
      );
      
      if (response.ok) {
        const config = await response.json();
        if (config.domains && Array.isArray(config.domains)) {
          setDnsxSelectedDomainsCount(config.domains.length);
        } else {
          setDnsxSelectedDomainsCount(0);
        }
        
        // Always calculate wildcard domains count from discovered domains
        if (config.wildcard_domains && Array.isArray(config.wildcard_domains) && config.wildcard_domains.length > 0) {
          try {
            // Fetch all scope targets to find wildcard targets
            const scopeTargetsResponse = await targetFetch(
              `/api/scopetarget/read`
            );
            
            if (scopeTargetsResponse.ok) {
              const scopeTargetsData = await scopeTargetsResponse.json();
              const targets = Array.isArray(scopeTargetsData) ? scopeTargetsData : scopeTargetsData.targets;
              
              if (targets && Array.isArray(targets)) {
                let totalDiscoveredDomains = 0;
                
                // Find wildcard targets that match our saved wildcard domains
                const wildcardTargets = targets.filter(target => {
                  if (!target || target.type !== 'Wildcard') return false;
                  
                  const rootDomainFromWildcard = target.scope_target.startsWith('*.') 
                    ? target.scope_target.substring(2) 
                    : target.scope_target;
                  
                  return config.wildcard_domains.includes(rootDomainFromWildcard);
                });
                
                // Count discovered domains from each wildcard target
                for (const wildcardTarget of wildcardTargets) {
                  try {
                    const liveWebServersResponse = await targetFetch(
                      `/api/api/scope-targets/${wildcardTarget.id}/target-urls`
                    );
                    
                    if (liveWebServersResponse.ok) {
                      const liveWebServersData = await liveWebServersResponse.json();
                      const targetUrls = Array.isArray(liveWebServersData) ? liveWebServersData : liveWebServersData.target_urls;
                      
                      if (targetUrls && Array.isArray(targetUrls)) {
                        const discoveredDomains = Array.from(new Set(
                          targetUrls
                            .map(url => {
                              try {
                                if (!url || !url.url) return null;
                                const urlObj = new URL(url.url);
                                return urlObj.hostname;
                              } catch {
                                return null;
                              }
                            })
                            .filter(domain => domain && domain !== wildcardTarget.scope_target)
                        ));
                        
                        totalDiscoveredDomains += discoveredDomains.length;
                      }
                    }
                  } catch (error) {
                    console.error(`Error fetching wildcard domains for ${wildcardTarget.scope_target}:`, error);
                  }
                }
                
                setDnsxWildcardDomainsCount(totalDiscoveredDomains);
              } else {
                setDnsxWildcardDomainsCount(0);
              }
            } else {
              setDnsxWildcardDomainsCount(0);
            }
          } catch (error) {
            console.error('Error calculating wildcard domains count:', error);
            setDnsxWildcardDomainsCount(0);
          }
        } else {
          setDnsxWildcardDomainsCount(0);
        }
      } else {
        setDnsxSelectedDomainsCount(0);
        setDnsxWildcardDomainsCount(0);
      }
    } catch (error) {
      console.error('Error loading DNSx config:', error);
      setDnsxSelectedDomainsCount(0);
      setDnsxWildcardDomainsCount(0);
    }
  };

  // Add DNSx Company handlers
  const handleCloseDNSxCompanyResultsModal = () => setShowDNSxCompanyResultsModal(false);
  const handleOpenDNSxCompanyResultsModal = () => setShowDNSxCompanyResultsModal(true);
  
  const handleCloseDNSxCompanyHistoryModal = () => setShowDNSxCompanyHistoryModal(false);
  const handleOpenDNSxCompanyHistoryModal = () => setShowDNSxCompanyHistoryModal(true);

  const startDNSxCompanyScan = async () => {
    if (!activeTarget) {
      console.error('No active target selected');
      return;
    }

    try {
      const response = await targetFetch(
        `/api/dnsx-config/${activeTarget.id}`
      );
      
      if (!response.ok) {
        console.error('No DNSx configuration found');
        setToastTitle('Configuration Required');
        setToastMessage('Please configure domains in the DNSx configuration before starting the scan.');
        setShowToast(true);
        setTimeout(() => setShowToast(false), 5000);
        return false;
      }

      const config = await response.json();
      
      if (!config.domains || config.domains.length === 0) {
        console.error('No domains configured for DNSx scan');
        setToastTitle('Configuration Required');
        setToastMessage('Please select domains in the DNSx configuration before starting the scan.');
        setShowToast(true);
        setTimeout(() => setShowToast(false), 5000);
        return false;
      }

      return await initiateDNSxCompanyScan(
        activeTarget,
        config.domains,
        setIsDNSxCompanyScanning,
        setDnsxCompanyScans,
        setMostRecentDNSxCompanyScan,
        setMostRecentDNSxCompanyScanStatus,
        setDnsxCompanyDnsRecords
      );
    } catch (error) {
      console.error('Error starting DNSx Company scan:', error);
      setToastTitle('Error');
      setToastMessage('Failed to start DNSx scan. Please try again.');
      setShowToast(true);
      setTimeout(() => setShowToast(false), 5000);
      return false;
    }
  };

  const handleTrimNetworkRanges = () => {
    handleOpenTrimNetworkRangesModal();
  };

  const startAmassEnumCompanyScan = async () => {
    if (!activeTarget) {
      console.error('No active target selected');
      return;
    }

    try {
      const response = await targetFetch(
        `/api/amass-enum-config/${activeTarget.id}`
      );
      
      if (!response.ok) {
        console.error('No Amass Enum configuration found');
        setToastTitle('Configuration Required');
        setToastMessage('Please configure domains in the Amass Enum configuration before starting the scan.');
        setShowToast(true);
        setTimeout(() => setShowToast(false), 5000);
        return false;
      }

      const config = await response.json();
      
      if (!config.domains || config.domains.length === 0) {
        console.error('No domains configured for Amass Enum scan');
        setToastTitle('Configuration Required');
        setToastMessage('Please select domains in the Amass Enum configuration before starting the scan.');
        setShowToast(true);
        setTimeout(() => setShowToast(false), 5000);
        return false;
      }

      return await initiateAmassEnumCompanyScan(
        activeTarget,
        config.domains,
        setIsAmassEnumCompanyScanning,
        setAmassEnumCompanyScans,
        setMostRecentAmassEnumCompanyScan,
        setMostRecentAmassEnumCompanyScanStatus,
        setAmassEnumCompanyCloudDomains
      );
    } catch (error) {
      console.error('Error starting Amass Enum Company scan:', error);
      setToastTitle('Error');
      setToastMessage('Failed to start Amass Enum scan. Please try again.');
      setShowToast(true);
      setTimeout(() => setShowToast(false), 5000);
      return false;
    }
  };

  // G1.8: three identical duplicate Amass-Enum-Company scan effects were removed here (they
  // were exact copies of the canonical "Amass Enum Company scans useEffect" above and fired the
  // same ~3 network calls each on every target switch). The canonical one remains.

  const scanStore = useMemo(() => createScanStore(), []);
  const openActivityRef = useRef(null);
  const scanSources = buildScanSources({
    activeTarget,
    autoScan,
    autoScanCurrentStep,
    isWildfireRunning,
    wildfireProgress,
    isSlowburnRunning,
    slowburnProgress,
    // Company
    amassIntelScans,
    mostRecentAmassIntelScan,
    mostRecentAmassIntelScanStatus,
    isAmassIntelScanning,
    amassIntelNetworkRanges,
    handleOpenAmassIntelResultsModal,
    metabigorCompanyScans,
    mostRecentMetabigorCompanyScan,
    mostRecentMetabigorCompanyScanStatus,
    isMetabigorCompanyScanning,
    metabigorNetworkRanges,
    handleOpenMetabigorCompanyResultsModal,
    ipPortScans,
    mostRecentIPPortScan,
    mostRecentIPPortScanStatus,
    isIPPortScanning,
    handleOpenLiveWebServersResultsModal,
    companyMetaDataScans,
    mostRecentCompanyMetaDataScan,
    isCompanyMetaDataScanning,
    ctlCompanyScans,
    mostRecentCTLCompanyScan,
    mostRecentCTLCompanyScanStatus,
    isCTLCompanyScanning,
    handleOpenCTLCompanyResultsModal,
    securityTrailsCompanyScans,
    mostRecentSecurityTrailsCompanyScan,
    mostRecentSecurityTrailsCompanyScanStatus,
    isSecurityTrailsCompanyScanning,
    handleOpenSecurityTrailsCompanyResultsModal,
    gitHubReconScans,
    mostRecentGitHubReconScan,
    mostRecentGitHubReconScanStatus,
    isGitHubReconScanning,
    handleOpenGitHubReconResultsModal,
    shodanCompanyScans,
    mostRecentShodanCompanyScan,
    mostRecentShodanCompanyScanStatus,
    isShodanCompanyScanning,
    handleOpenShodanCompanyResultsModal,
    censysCompanyScans,
    mostRecentCensysCompanyScan,
    mostRecentCensysCompanyScanStatus,
    isCensysCompanyScanning,
    handleOpenCensysCompanyResultsModal,
    investigateScans,
    mostRecentInvestigateScan,
    mostRecentInvestigateScanStatus,
    isInvestigateScanning,
    consolidatedCompanyDomainsCount,
    amassEnumCompanyScans,
    mostRecentAmassEnumCompanyScan,
    mostRecentAmassEnumCompanyScanStatus,
    isAmassEnumCompanyScanning,
    amassEnumCompanyCloudDomains,
    handleOpenAmassEnumCompanyResultsModal,
    dnsxCompanyScans,
    mostRecentDNSxCompanyScan,
    mostRecentDNSxCompanyScanStatus,
    isDNSxCompanyScanning,
    dnsxCompanyDnsRecords,
    handleOpenDNSxCompanyResultsModal,
    cloudEnumScans,
    mostRecentCloudEnumScan,
    mostRecentCloudEnumScanStatus,
    isCloudEnumScanning,
    handleOpenCloudEnumResultsModal,
    katanaCompanyScans,
    mostRecentKatanaCompanyScan,
    mostRecentKatanaCompanyScanStatus,
    isKatanaCompanyScanning,
    katanaCompanyCloudAssets,
    handleOpenKatanaCompanyResultsModal,
    nucleiScans,
    mostRecentNucleiScan,
    mostRecentNucleiScanStatus,
    isNucleiScanning,
    nucleiTotalFindings: getNucleiTotalFindings(),
    handleOpenNucleiResultsModal,
    // Wildcard
    amassScans,
    mostRecentAmassScan,
    mostRecentAmassScanStatus,
    isScanning,
    subdomains,
    handleOpenSubdomainsModal,
    sublist3rScans,
    mostRecentSublist3rScan,
    mostRecentSublist3rScanStatus,
    isSublist3rScanning,
    handleOpenSublist3rResultsModal,
    assetfinderScans,
    mostRecentAssetfinderScan,
    mostRecentAssetfinderScanStatus,
    isAssetfinderScanning,
    handleOpenAssetfinderResultsModal,
    gauScans,
    mostRecentGauScan,
    mostRecentGauScanStatus,
    isGauScanning,
    handleOpenGauResultsModal,
    ctlScans,
    mostRecentCTLScan,
    mostRecentCTLScanStatus,
    isCTLScanning,
    handleOpenCTLResultsModal,
    subfinderScans,
    mostRecentSubfinderScan,
    mostRecentSubfinderScanStatus,
    isSubfinderScanning,
    handleOpenSubfinderResultsModal,
    httpxScans,
    mostRecentHttpxScan,
    mostRecentHttpxScanStatus,
    isHttpxScanning,
    handleOpenHttpxResultsModal,
    shuffleDNSScans,
    mostRecentShuffleDNSScan,
    mostRecentShuffleDNSScanStatus,
    isShuffleDNSScanning,
    handleOpenShuffleDNSResultsModal,
    cewlScans,
    mostRecentCeWLScan,
    mostRecentCeWLScanStatus,
    isCeWLScanning,
    shuffleDNSCustomScans,
    mostRecentShuffleDNSCustomScan,
    mostRecentShuffleDNSCustomScanStatus,
    handleOpenCeWLResultsModal,
    gospiderScans,
    mostRecentGoSpiderScan,
    mostRecentGoSpiderScanStatus,
    isGoSpiderScanning,
    handleOpenGoSpiderResultsModal,
    subdomainizerScans,
    mostRecentSubdomainizerScan,
    mostRecentSubdomainizerScanStatus,
    isSubdomainizerScanning,
    handleOpenSubdomainizerResultsModal,
    MetaDataScans,
    mostRecentMetaDataScan,
    isMetaDataScanning,
    handleOpenMetaDataModal,
    nucleiScreenshotScans,
    mostRecentNucleiScreenshotScan,
    mostRecentNucleiScreenshotScanStatus,
    isNucleiScreenshotScanning,
    wildcardNucleiScans,
    mostRecentWildcardNucleiScan,
    mostRecentWildcardNucleiScanStatus,
    isWildcardNucleiScanning,
    wildcardNucleiTotalFindings: getWildcardNucleiTotalFindings(),
    handleOpenWildcardNucleiResultsModal,
    // URL
    wafProbeScans,
    mostRecentWAFProbeScan,
    isWAFProbeScanning,
    wafProbeRunError,
    handleOpenWAFProbeResultsModal,
    detectRun,
    flowCardMetrics,
    handleOpenRequestFlowsModal,
    toolEndpointCounts,
    waybackURLsScans,
    mostRecentWaybackURLsScan,
    mostRecentWaybackURLsScanStatus,
    isWaybackURLsScanning,
    handleOpenWaybackURLsResultsModal,
    linkFinderURLScans,
    mostRecentLinkFinderURLScan,
    mostRecentLinkFinderURLScanStatus,
    isLinkFinderURLScanning,
    handleOpenLinkFinderURLResultsModal,
    gauURLScans,
    mostRecentGAUURLScan,
    mostRecentGAUURLScanStatus,
    isGAUURLScanning,
    handleOpenGAUURLResultsModal,
    katanaURLScans,
    mostRecentKatanaURLScan,
    mostRecentKatanaURLScanStatus,
    isKatanaURLScanning,
    handleOpenKatanaURLResultsModal,
    goSpiderURLScans,
    mostRecentGoSpiderURLScan,
    mostRecentGoSpiderURLScanStatus,
    isGoSpiderURLScanning,
    handleOpenGoSpiderURLResultsModal,
    endpointScanRun,
    isEndpointScanRunning,
    consolidatedEndpointCount,
    handleOpenEndpointScanResultsModal,
    arjunScans,
    mostRecentArjunScan,
    mostRecentArjunScanStatus,
    isArjunScanning,
    handleOpenArjunResultsModal,
    x8Scans,
    mostRecentX8Scan,
    mostRecentX8ScanStatus,
    isX8Scanning,
    handleOpenX8ResultsModal,
    ffufRun,
    isFFUFRunning,
    ffufFindingCount,
    handleOpenFFUFURLResultsModal,
    attackVectorReflection,
    isProbingReflection,
    attackVectorReflectionError,
    handleOpenUniqueAttackVectorsModal,
    triageRunStatus,
    triageRunError,
    handleOpenTriageRunModal: () => setShowTriageRunModal(true),
    vectorToolStatus,
    handleOpenVectorToolResults: (tool) => {
      setVectorTool(tool);
      setShowVectorResultsModal(true);
    },
  });
  useScanBridge(scanStore, scanSources, activeTarget?.id);

  // Invalidate lean target-URL screenshot count when metadata or nuclei-screenshot ends (BUILD-SPEC 1.11.1, Q15).
  useEffect(() => {
    if (!activeTarget?.id || activeTarget.type !== 'Wildcard') return undefined;
    const targetIdForEffect = activeTarget.id;
    return scanStore.onTransition((event) => {
      const key = event?.scan?.toolKey;
      if (key === 'metadata' || key === 'nuclei-screenshot') {
        queryClient.invalidateQueries({ queryKey: targetURLsKey(targetIdForEffect, 'lean') });
      }
    });
  }, [scanStore, queryClient, activeTarget?.id, activeTarget?.type]);

  // The endpoint totals of the URL crawlers only move when one of them finishes.
  useEffect(() => {
    if (!activeTarget?.id || activeTarget.type !== 'URL') return undefined;
    return scanStore.onTransition((event) => {
      if (URL_CRAWLER_KEYS.has(event?.scan?.toolKey)) fetchArchiveHostCounts();
    });
  }, [scanStore, activeTarget?.id, activeTarget?.type]); // eslint-disable-line react-hooks/exhaustive-deps

  const openRunHistory = useCallback(
    async (toolKey, opts = {}) => {
      const toolRec = TOOL_NAMES[toolKey];
      const name = toolRec?.name || toolKey;
      const targetName = activeTarget?.scope_target || '';
      const targetPrefix = targetName ? `${targetName} \u00b7 ` : '';

      const localMap = {
        sublist3r: {
          runs: sublist3rScans,
          section: 'Subdomain scraping',
          foundLabel: 'Subdomains',
          foundValue: (s) => countLines(s?.result) ?? 0,
        },
        assetfinder: {
          runs: assetfinderScans,
          section: 'Subdomain scraping',
          foundLabel: 'Subdomains',
          foundValue: (s) => countLines(s?.result) ?? 0,
        },
        gau: {
          runs: gauScans,
          section: 'Subdomain scraping',
          foundLabel: 'Subdomains',
          foundValue: (s) => gauSubdomainCount(s) ?? 0,
        },
        ctl: {
          runs: ctlScans,
          section: 'Subdomain scraping',
          foundLabel: 'Subdomains',
          foundValue: (s) => countLines(s?.result) ?? 0,
        },
        subfinder: {
          runs: subfinderScans,
          section: 'Subdomain scraping',
          foundLabel: 'Subdomains',
          foundValue: (s) => countLines(s?.result) ?? 0,
        },
        shuffledns: {
          runs: shuffleDNSScans,
          section: 'Brute force',
          foundLabel: 'Subdomains',
          foundValue: (s) => countLines(s?.result) ?? 0,
        },
        cewl: {
          runs: shuffleDNSCustomScans?.length ? shuffleDNSCustomScans : cewlScans,
          section: 'Brute force',
          foundLabel: 'Subdomains',
          foundValue: (s) => countLines(s?.result) ?? 0,
        },
        gospider: {
          runs: gospiderScans,
          section: 'JavaScript and link discovery',
          foundLabel: 'Subdomains',
          foundValue: (s) => countLines(s?.result) ?? 0,
        },
        subdomainizer: {
          runs: subdomainizerScans,
          section: 'JavaScript and link discovery',
          foundLabel: 'Subdomains',
          foundValue: (s) => countLines(s?.result) ?? 0,
        },
        metadata: {
          runs: MetaDataScans,
          section: 'Decision point',
          foundLabel: 'Web servers',
          foundValue: (s) => Number(s?.total_urls ?? 0),
        },
        waybackurls: {
          runs: waybackURLsScans,
          section: 'Archive and JavaScript mining',
          foundLabel: 'Endpoints',
          foundValue: countURLToolEndpoints,
        },
        'linkfinder-url': {
          runs: linkFinderURLScans,
          section: 'Archive and JavaScript mining',
          foundLabel: 'Endpoints',
          foundValue: countURLToolEndpoints,
        },
        'gau-url': {
          runs: gauURLScans,
          section: 'Archive and JavaScript mining',
          foundLabel: 'Endpoints',
          foundValue: countURLToolEndpoints,
        },
        'katana-url': {
          runs: katanaURLScans,
          section: 'Live target crawling',
          foundLabel: 'Endpoints',
          foundValue: countURLToolEndpoints,
        },
        'gospider-url': {
          runs: goSpiderURLScans,
          section: 'Live target crawling',
          foundLabel: 'Endpoints',
          foundValue: countURLToolEndpoints,
        },
        arjun: {
          runs: arjunScans,
          section: 'Hidden vectors: chunking',
          foundLabel: 'Parameters',
          foundValue: (s) => Number(s?.parameters_found ?? 0),
        },
        x8: {
          runs: x8Scans,
          section: 'Hidden vectors: chunking',
          foundLabel: 'Parameters',
          foundValue: (s) => Number(s?.parameters_found ?? 0),
        },
      };

      const entry = localMap[toolKey];
      if (entry) {
        setRunHistoryModal({
          toolKey,
          title: `${name} history`,
          lead: `${targetPrefix}${entry.section} \u00b7 select a run to see it`,
          runs: Array.isArray(entry.runs) ? entry.runs : [],
          foundLabel: entry.foundLabel,
          foundValue: entry.foundValue,
          tableId: `${toolKey}-history`,
          status: 'ready',
          error: null,
        });
        return;
      }

      if (opts.category && activeTarget?.id) {
        const secLabel = opts.sectionTitle || opts.category;
        setRunHistoryModal({
          toolKey,
          title: `${name} history`,
          lead: `${targetPrefix}${secLabel} \u00b7 select a run to see it`,
          runs: [],
          foundLabel: 'Findings',
          foundValue: (s) => Number(s?.finding_count ?? 0),
          targetsValue: (s) => Number(s?.eligible_vectors ?? 0),
          tableId: `${toolKey}-history`,
          status: 'loading',
          error: null,
        });
        try {
          const res = await targetFetch(
            `/api/${encodeURIComponent(opts.category)}/${encodeURIComponent(activeTarget.id)}/${encodeURIComponent(toolKey)}/runs`
          );
          if (!res.ok) throw new Error(`Failed to load ${name} runs`);
          const data = await res.json();
          const list = Array.isArray(data) ? data : (Array.isArray(data?.runs) ? data.runs : []);
          setRunHistoryModal((prev) =>
            prev && prev.toolKey === toolKey
              ? { ...prev, runs: list, status: 'ready', error: null }
              : prev
          );
        } catch (err) {
          setRunHistoryModal((prev) =>
            prev && prev.toolKey === toolKey
              ? { ...prev, status: 'error', error: err?.message || `We couldn't load ${name} run history.` }
              : prev
          );
        }
      }
    },
    [
      activeTarget?.id,
      activeTarget?.scope_target,
      sublist3rScans,
      assetfinderScans,
      gauScans,
      ctlScans,
      subfinderScans,
      shuffleDNSScans,
      shuffleDNSCustomScans,
      cewlScans,
      gospiderScans,
      subdomainizerScans,
      MetaDataScans,
      waybackURLsScans,
      linkFinderURLScans,
      gauURLScans,
      katanaURLScans,
      goSpiderURLScans,
      arjunScans,
      x8Scans,
    ]
  );

  const autoScanMeta = useMemo(
    () => ({
      active: Boolean(autoScan?.isRunning || autoScan?.isPaused),
      currentStep: autoScan?.currentStep || null,
      enabledSteps: autoScan?.steps
        ? new Set(autoScan.steps.filter((step) => step.state !== 'skipped').map((step) => step.key))
        : null,
    }),
    [autoScan?.isRunning, autoScan?.isPaused, autoScan?.currentStep, autoScan?.steps]
  );

  const assignTargetWorkflow = useCallback(
    async (targetId, workflowId) => {
      if (!targetId) return false;
      const res = await fetch(`/api/scopetarget/${targetId}/workflow`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ workflow_id: workflowId || null }),
      });
      if (!res.ok) {
        const msg = await res.text().catch(() => '');
        throw new Error(msg || `Failed to switch workflow (${res.status})`);
      }
      await Promise.all([fetchScopeTargets({ keepOpen: true }), fetchCustomWorkflows()]);
      return true;
    },
    [fetchCustomWorkflows]
  );

  const targetDataRefreshSignal = [
    consolidatedNetworkRangesCount,
    amassIntelNetworkRanges?.length || 0,
    consolidatedCompanyDomainsCount,
    attackSurfaceASNsCount,
    attackSurfaceCloudAssetsCount,
    attackSurfaceFQDNsCount,
    attackSurfaceIPAddressesCount,
    attackSurfaceLiveWebServersCount,
    attackSurfaceNetworkRangesCount,
    consolidatedEndpointCount,
    attackVectorCounts?.total || 0,
    reverseWhoisDomains?.length || 0,
    mostRecentIPPortScan?.scan_id || '',
    mostRecentIPPortScan?.status || '',
    mostRecentHttpxScan?.scan_id || '',
    mostRecentHttpxScan?.status || '',
    mostRecentShuffleDNSScan?.scan_id || '',
    mostRecentShuffleDNSScan?.status || '',
    mostRecentShuffleDNSCustomScan?.scan_id || '',
    mostRecentShuffleDNSCustomScan?.status || '',
    mostRecentCeWLScan?.scan_id || '',
    mostRecentCeWLScan?.status || '',
    mostRecentGoSpiderScan?.scan_id || '',
    mostRecentGoSpiderScan?.status || '',
    mostRecentSubdomainizerScan?.scan_id || '',
    mostRecentSubdomainizerScan?.status || '',
    mostRecentCTLCompanyScan?.status || '',
    mostRecentSecurityTrailsCompanyScan?.status || '',
    mostRecentCensysCompanyScan?.status || '',
    mostRecentGitHubReconScan?.status || '',
    mostRecentShodanCompanyScan?.status || '',
    mostRecentMetabigorCompanyScan?.status || '',
    mostRecentGoogleDorkingScanStatus || '',
    autoScan?.currentStep || '',
  ].join('|');

  const {
    targetData,
    freshlyUnlockedIds,
    freshlyUnlockedSet: freshlyUnlockedSections,
    dismissUnlockedSection,
    refreshTargetData,
  } = useTargetDataLocks({
    activeTarget,
    workflow: activeWorkflowDef,
    routeSectionId: route?.sectionId || 'overview',
    scanStore,
    refreshSignal: targetDataRefreshSignal,
  });

  const setSectionChildTargets = useCallback((sectionKey, items) => {
    if (!sectionKey) return;
    setChildTargetsBySection((prev) => ({
      ...prev,
      [sectionKey]: Array.isArray(items) ? items : [],
    }));
  }, []);

  const childTargetCounts = useMemo(() => {
    if (!activeTarget) return null;
    const wf = workflowForTargetType(activeTarget.type);
    const linked = (scopeTargets || []).filter((t) => t.parent_id === activeTarget.id);
    const wildcardLinked = linked.filter((t) => t.type === 'Wildcard').length;
    const urlLinked = linked.filter((t) => t.type === 'URL').length;
    const wfItems = childTargetsBySection[`${wf}/wildcard-workflow`];
    const urlItems = childTargetsBySection[`${wf}/url-workflow`];
    const wfCount = Array.isArray(wfItems) ? wfItems.length : (wildcardLinked > 0 ? wildcardLinked : null);
    const urlCount = Array.isArray(urlItems) ? urlItems.length : (urlLinked > 0 ? urlLinked : null);
    return { wildcard: wfCount, url: urlCount };
  }, [activeTarget, scopeTargets, childTargetsBySection]);

  const openGlobalScansWithTargets = useCallback((ids) => {
    setGlobalScansInitialTargetIds(Array.isArray(ids) ? ids : []);
    navigate('#/global-scans');
  }, [navigate]);

  const clearGlobalScansInitialTargetIds = useCallback(() => {
    setGlobalScansInitialTargetIds(null);
  }, []);

  const hrefForSection = useCallback(
    (secId) => {
      if (!activeTarget) return `#/${secId || 'overview'}`;
      const wf = workflowForTargetType(activeTarget.type);
      return serializeHashRoute({
        view: 'workspace',
        workflow: wf,
        sectionId: secId || 'overview',
        targetId: activeTarget.id,
      });
    },
    [activeTarget]
  );

  const ws = {
    WAF_POSTURE,
    activeTarget,
    activeWorkflowDef,
    amassEnumCompanyCloudDomains,
    amassEnumScannedDomainsCount,
    amassIntelNetworkRanges,
    archiveHostCounts,
    assignTargetWorkflow,
    attackSurfaceASNsCount,
    attackSurfaceCloudAssetsCount,
    attackSurfaceFQDNsCount,
    attackSurfaceIPAddressesCount,
    attackSurfaceLiveWebServersCount,
    attackSurfaceNetworkRangesCount,
    attackVectorCounts,
    attackVectorCoverage,
    attackVectorReflection,
    attackVectorReflectionError,
    authFlowCounts,
    authzCounts,
    autoScan,
    autoScanCurrentStep,
    childTargetCounts,
    childTargetsBySection,
    clearGlobalScansInitialTargetIds,
    cloudDomains,
    consolidatedCompanyDomains,
    consolidatedCompanyDomainsCount,
    consolidatedCount,
    consolidatedEndpointCount,
    consolidatedNetworkRanges,
    consolidatedNetworkRangesCount,
    consolidatedSubdomains,
    createThreatNote,
    customWorkflows,
    deleteThreatNote,
    detectRun,
    detectRunLive,
    dismissUnlockedSection,
    dnsRecords,
    fetchCustomWorkflows,
    dnsxCompanyDnsRecords,
    dnsxScannedDomainsCount,
    endpointScanProgress,
    endpointScanRun,
    endpointWorkflowError,
    fetchScopeTargets,
    fetchThreatNotes,
    ffufFindingCount,
    ffufFlowSteps,
    ffufNotableCount,
    ffufRun,
    flowCardMetrics,
    getNucleiEstimatedScanTime,
    getNucleiImpactfulFindings,
    getNucleiSelectedTargetsCount,
    getNucleiSelectedTemplatesCount,
    getNucleiTotalFindings,
    getResultLength,
    getWildcardNucleiImpactfulFindings,
    getWildcardNucleiSelectedTargetsCount,
    getWildcardNucleiSelectedTemplatesCount,
    getWildcardNucleiTotalFindings,
    googleDorkingDomains,
    handleAddAttackVectorManually,
    handleAttackToolAction,
    handleCancelEndpointScan,
    handleCancelReflectionProbe,
    handleCancelTriageRun,
    handleStartTriageRun,
    handleConsolidate,
    handleConsolidateAttackSurface,
    handleConsolidateAttackVectors,
    handleConsolidateCompanyDomains,
    handleConsolidateEndpoints,
    handleConsolidateNetworkRanges,
    handleDelete,
    handleDiscoverLiveIPs,
    handleInvestigateEndpoints,
    handleInvestigateFQDNs,
    handleInvestigateRootDomains,
    handleLiveWebServersResults,
    handleOpen,
    handleOpenAddWildcardTargetsModal,
    handleOpenAmassEnumCompanyHistoryModal,
    handleOpenAmassEnumCompanyResultsModal,
    handleOpenAmassEnumConfigModal,
    handleOpenAmassIntelHistoryModal,
    handleOpenAmassIntelResultsModal,
    handleOpenApplicationQuestionsModal,
    handleOpenArjunConfigModal,
    handleOpenArjunResultsModal,
    handleOpenAssetfinderResultsModal,
    handleOpenAttackSurfaceVisualizationModal,
    handleOpenAttackVectorConfigureModal,
    handleOpenCTLCompanyHistoryModal,
    handleOpenCTLCompanyResultsModal,
    handleOpenCTLResultsModal,
    handleOpenCeWLResultsModal,
    handleOpenCensysCompanyHistoryModal,
    handleOpenCensysCompanyResultsModal,
    handleOpenAmassResults,
    handleOpenClientIdentityModal,
    handleOpenCloudEnumConfigModal,
    handleOpenCloudEnumHistoryModal,
    handleOpenCloudEnumResultsModal,
    handleOpenConfigureHttpxModal,
    handleOpenConfigureMetaDataModal,
    handleOpenDNSxCompanyHistoryModal,
    handleOpenDNSxCompanyResultsModal,
    handleOpenDNSxConfigModal,
    handleOpenDiscretionaryAccessModal,
    handleOpenEndpointScanResultsModal,
    handleOpenExploreAttackSurfaceModal,
    handleOpenExportModal,
    handleOpenExtensionInstallModal,
    handleOpenFFUFConfigModal,
    handleOpenFFUFSettingsModal,
    handleOpenFFUFURLResultsModal,
    handleOpenFlowConfigureModal,
    handleOpenGAUURLResultsModal,
    handleOpenGauResultsModal,
    handleOpenGitHubReconHistoryModal,
    handleOpenGitHubReconResultsModal,
    handleOpenGoSpiderResultsModal,
    handleOpenGoSpiderURLResultsModal,
    handleOpenGoogleDorkingResultsModal,
    handleOpenHttpxResultsModal,
    handleOpenImportModal,
    handleOpenInfraModal,
    handleOpenKatanaCompanyConfigModal,
    handleOpenKatanaCompanyHistoryModal,
    handleOpenKatanaCompanyResultsModal,
    handleOpenKatanaURLResultsModal,
    handleOpenLinkFinderURLResultsModal,
    handleOpenManageAttackSurfaceModal,
    handleOpenManageEndpointsModal,
    handleOpenManageSessionsModal,
    handleOpenManualAuthFlowModal,
    handleOpenManualCrawlResultsModal,
    handleOpenMechanismsModal,
    handleOpenMetaDataModal,
    handleOpenMetabigorCompanyHistoryModal,
    handleOpenMetabigorCompanyResultsModal,
    handleOpenNotableObjectsModal,
    handleOpenNucleiConfigModal,
    handleOpenNucleiHistoryModal,
    handleOpenNucleiResultsModal,
    handleOpenPointersModal,
    handleOpenPolicyAccessModal,
    handleOpenPossibleAttacksModal,
    handleOpenROIReport,
    handleOpenReconResultsModal,
    handleOpenRecordAuthFlowsModal,
    handleOpenRefreshSessionModal,
    handleOpenReplayRequestsModal,
    handleOpenRequestFlowBuilderModal,
    handleOpenRequestFlowsModal,
    handleOpenReverseWhoisResultsModal,
    handleOpenRoleAccessModal,
    handleOpenScanHistoryModal,
    handleOpenSecurityControlsModal,
    handleOpenSecurityTrailsCompanyHistoryModal,
    handleOpenSecurityTrailsCompanyResultsModal,
    handleOpenSessionInvestigateModal,
    handleOpenSettingsModal,
    handleOpenShodanCompanyHistoryModal,
    handleOpenShodanCompanyResultsModal,
    handleOpenShuffleDNSResultsModal,
    handleOpenSubdomainizerResultsModal,
    handleOpenSubdomainsModal,
    handleOpenSubfinderResultsModal,
    handleOpenSublist3rResultsModal,
    handleOpenTargetUrl,
    handleOpenThreatModelModal,
    handleOpenTrimRootDomainsModal,
    handleOpenUniqueAttackVectorsModal,
    handleOpenUniqueSubdomainsModal,
    handleOpenWAFProbeResultsModal,
    handleOpenWaybackURLsResultsModal,
    handleOpenWildcardNucleiConfigModal,
    handleOpenWildcardNucleiHistoryModal,
    handleOpenWildcardNucleiResultsModal,
    handleOpenX8ConfigModal,
    handleOpenX8ResultsModal,
    handlePortScanning,
    handleProbeReflection,
    handleRunDetectFlows,
    handleSetThreatTestStatus,
    handleTrimNetworkRanges,
    openRunHistory,
    hasCensysApiKey,
    hasGitHubApiKey,
    hasSecurityTrailsApiKey,
    hasShodanApiKey,
    httpxScans,
    isAmassEnumCompanyScanning,
    isAmassIntelScanning,
    isArjunScanning,
    isAssetfinderScanning,
    isAutoScanCancelling,
    isAutoScanPaused,
    isAutoScanPausing,
    isAutoScanning,
    isCTLCompanyScanning,
    isCTLScanning,
    isCeWLScanning,
    isCensysCompanyScanning,
    isCloudEnumScanning,
    isCompanyMetaDataScanning,
    isConsolidating,
    isConsolidatingAttackSurface,
    isConsolidatingAttackVectors,
    isConsolidatingCompanyDomains,
    isConsolidatingEndpoints,
    isConsolidatingNetworkRanges,
    isDNSxCompanyScanning,
    isEndpointScanRunning,
    isFFUFRunning,
    isGAUURLScanning,
    isGauScanning,
    isGitHubReconScanning,
    isGoSpiderScanning,
    isGoSpiderURLScanning,
    isGoogleDorkingScanning,
    isHttpxScanning,
    isIPPortScanning,
    isInvestigateScanning,
    isInvestigatingFQDNs,
    isKatanaCompanyScanning,
    isKatanaURLScanning,
    isLinkFinderURLScanning,
    isMetaDataScanning,
    isMetabigorCompanyScanning,
    isNucleiScanDisabled,
    isNucleiScanning,
    isProbingReflection,
    isScanning,
    isSecurityTrailsCompanyScanning,
    isShodanCompanyScanning,
    isShuffleDNSScanning,
    isSlowburnRunning,
    isSubdomainizerScanning,
    isSubfinderScanning,
    isSublist3rScanning,
    isWAFProbeScanning,
    isWaybackURLsScanning,
    isWildcardNucleiScanDisabled,
    isWildcardNucleiScanning,
    isWildfireRunning,
    isX8Scanning,
    katanaCompanyCloudAssets,
    lastWorkspaceHash,
    linkFinderJS,
    manualCrawlAdjacentCount,
    manualCrawlAdjacentHostCount,
    manualCrawlAuthHostCount,
    manualCrawlConnected,
    manualCrawlLiveSession,
    manualCrawlDirectCount,
    metabigorNetworkRanges,
    methodChooserIntent,
    mostRecentAmassEnumCompanyScan,
    mostRecentAmassEnumCompanyScanStatus,
    mostRecentAmassIntelScan,
    mostRecentAmassIntelScanStatus,
    mostRecentAmassScan,
    mostRecentAmassScanStatus,
    mostRecentArjunScan,
    mostRecentArjunScanStatus,
    mostRecentAssetfinderScan,
    mostRecentAssetfinderScanStatus,
    mostRecentCTLCompanyScan,
    mostRecentCTLCompanyScanStatus,
    mostRecentCTLScan,
    mostRecentCTLScanStatus,
    mostRecentCeWLScan,
    mostRecentCeWLScanStatus,
    mostRecentCensysCompanyScan,
    mostRecentCensysCompanyScanStatus,
    mostRecentCloudEnumScan,
    mostRecentCloudEnumScanStatus,
    mostRecentCompanyMetaDataScanStatus,
    mostRecentDNSxCompanyScan,
    mostRecentDNSxCompanyScanStatus,
    mostRecentGAUURLScanStatus,
    mostRecentGauScan,
    mostRecentGauScanStatus,
    mostRecentGitHubReconScan,
    mostRecentGitHubReconScanStatus,
    mostRecentGoSpiderScan,
    mostRecentGoSpiderScanStatus,
    mostRecentGoSpiderURLScanStatus,
    mostRecentGoogleDorkingScanStatus,
    mostRecentHttpxScan,
    mostRecentHttpxScanStatus,
    mostRecentIPPortScan,
    mostRecentKatanaCompanyScan,
    mostRecentKatanaCompanyScanStatus,
    mostRecentKatanaURLScanStatus,
    mostRecentLinkFinderURLScanStatus,
    mostRecentMetaDataScan,
    mostRecentMetaDataScanStatus,
    mostRecentMetabigorCompanyScan,
    mostRecentMetabigorCompanyScanStatus,
    mostRecentNucleiScan,
    mostRecentNucleiScreenshotScan,
    mostRecentSecurityTrailsCompanyScan,
    mostRecentSecurityTrailsCompanyScanStatus,
    mostRecentShodanCompanyScan,
    mostRecentShodanCompanyScanStatus,
    mostRecentShuffleDNSCustomScan,
    mostRecentShuffleDNSScan,
    mostRecentShuffleDNSScanStatus,
    mostRecentSubdomainizerScan,
    mostRecentSubdomainizerScanStatus,
    mostRecentSubfinderScan,
    mostRecentSubfinderScanStatus,
    mostRecentSublist3rScan,
    mostRecentSublist3rScanStatus,
    mostRecentWaybackURLsScanStatus,
    mostRecentWildcardNucleiScan,
    mostRecentX8Scan,
    mostRecentX8ScanStatus,
    navigate,
    needsSetupDetails: null,
    needsSetupTools: null,
    openConfigUpload,
    paramTargetCounts,
    refreshTargetData,
    replace,
    reverseWhoisDomains,
    route,
    scanHistory,
    scopeTargets,
    screenshotCount,
    sectionLocks: null,
    selectTarget,
    sessionTokenCounts,
    sessionTtl,
    freshlyUnlockedIds,
    freshlyUnlockedSections,
    globalScansInitialTargetIds,
    hrefForSection,
    openGlobalScansWithTargets,
    setSectionChildTargets,
    targetData,
    setAccessModalTarget,
    setCompanyConfigTool,
    setCrawlerConfigTool,
    setEndpointWorkflowError,
    setMethodChooserIntent,
    setShowAPIIntegrationModal,
    handleOpenSettingsApiKeys,
    setShowAccountSecurityModal,
    setShowIPPortScanConfigModal,
    setShowNotesModal,
    setShowTeamAdminModal,
    setShowTriageRunModal,
    setShowWAFProbeConfigModal,
    setThreatAuthFilter,
    setThreatFlowLink,
    setThreatSeverityFilter,
    setThreatShowAnimation,
    setThreatStatusFilter,
    setWafProbeRunError,
    setWildcardConfigTool,
    slowburnProgress,
    startAmassEnumCompanyScan,
    startAmassIntelScan,
    startAmassScan,
    startArjunScan,
    startAssetfinderScan,
    startCTLCompanyScan,
    startCTLScan,
    startCeWLScan,
    startCensysCompanyScan,
    startCloudEnumScan,
    startDNSxCompanyScan,
    startFFUFFlow,
    startGAUURLScan,
    startGauScan,
    startGitHubReconScan,
    startGoSpiderScan,
    startGoSpiderURLScan,
    startGoogleDorkingManualScan,
    startHttpxScan,
    startKatanaCompanyScan,
    startKatanaURLScan,
    startLinkFinderURLScan,
    startMetaDataScan,
    startMetabigorCompanyScan,
    startNucleiScan,
    startReverseWhoisManualScan,
    startSecurityTrailsCompanyScan,
    startShodanCompanyScan,
    startShuffleDNSScan,
    startSlowburn,
    cancelSlowburn,
    startSubdomainizerScan,
    startSubfinderScan,
    startSublist3rScan,
    startWAFProbeScan,
    startWaybackURLsScan,
    startWildcardNucleiScan,
    startWildfire,
    cancelWildfire,
    startX8Scan,
    subdomains,
    targetsLoadError,
    targetsLoaded,
    threatAuthFilter,
    threatFlowActionError,
    threatFlowBusyId,
    threatFlowChoices,
    threatFlowChoicesById,
    threatFlowChoicesError,
    threatFlowChoicesLoading,
    threatFlowChoicesTotal,
    threatFlowLinksByThreat,
    threatFlowLinksError,
    threatModelCounts,
    threatModelResultCount,
    threatModelResults,
    threatNotesActionError,
    threatNotesBusyId,
    threatNotesByThreat,
    threatNotesError,
    threatNotesLoaded,
    threatNotesLoading,
    threatSeverityFilter,
    threatShowAnimation,
    threatStatusCounts,
    threatStatusFilter,
    toolEndpointCounts,
    toolPreferences,
    isTurnedOff: toolPreferences.isTurnedOff,
    triageLine,
    triageRunError,
    triageRunStatus,
    triageRunning,
    updateThreatNote,
    vectorToolStatus,
    verdictCount,
    wafProbeCard,
    wafProbeRunError,
    wafProbeScans,
    wafProbeTargetCount,
    wildfireProgress,
  };
  ws.sectionLocks = computeSectionLocks(activeWorkflowDef, targetData, ws, scanStore);

  return (
    <ScanStateProvider
      store={scanStore}
      targetId={activeTarget?.id || null}
      targetLabel={activeTarget?.scope_target || ''}
      targetType={activeTarget?.type || ''}
      sectionLabelFor={sectionLabelFor}
      autoScanMeta={autoScanMeta}
      cancelCallbacks={{
        wildfire: cancelWildfire,
        slowburn: cancelSlowburn,
      }}
      onNavigateSection={(sectionKey) => navigate(`#/${sectionKey}`)}
      onOpenActivity={(opts) => openActivityRef.current?.(opts)}
    >
      <ToolPreferencesProvider value={toolPreferences}>
      <ActivityProvider
        activeTarget={activeTarget}
        scopeTargets={scopeTargets}
        autoScan={autoScan}
        onNavigateHash={navigate}
        onSelectTarget={selectTarget}
        hasSectionRoutes={true}
        openDrawerRef={openActivityRef}
      >
    <WorkspaceContext.Provider value={ws}>
      {showModal && (<Suspense fallback={null}><AddScopeTargetModal
        show={showModal}
        handleClose={handleClose}
        selections={selections}
        handleSelect={handleSelect}
        handleFormSubmit={handleSubmit}
        errorMessage={errorMessage}
        scopeTargets={scopeTargets}
        customWorkflows={customWorkflows}
        practiceOpen={practiceOpen}
      /></Suspense>)}

      {showAccountSecurityModal && (<Suspense fallback={null}><AccountSecurityModal
        show={showAccountSecurityModal}
        handleClose={() => setShowAccountSecurityModal(false)}
      /></Suspense>)}

      {showTeamAdminModal && (<Suspense fallback={null}><TeamAdminModal
        show={showTeamAdminModal}
        handleClose={() => setShowTeamAdminModal(false)}
      /></Suspense>)}

      {Boolean(accessModalTarget) && (<Suspense fallback={null}><TargetAccessModal
        show={Boolean(accessModalTarget)}
        handleClose={() => setAccessModalTarget(null)}
        target={accessModalTarget}
        onUpdated={fetchScopeTargets}
      /></Suspense>)}

      {showSettingsModal && (<Suspense fallback={null}><SettingsModal
        show={showSettingsModal}
        handleClose={handleCloseSettingsModal}
        initialTab={settingsModalInitialTab}
        onApiKeyDeleted={handleApiKeyDeleted}
        onApiKeySelected={handleApiKeySelected}
        onOpenImport={() => {
          handleCloseSettingsModal();
          handleOpenImportModal();
        }}
        onOpenExport={() => {
          handleCloseSettingsModal();
          handleOpenExportModal();
        }}
        onOpenTools={() => {
          handleCloseSettingsModal();
          handleOpenTools();
        }}
      /></Suspense>)}

      <Suspense fallback={<div />}>
        <ExportModal
          show={showExportModal}
          handleClose={handleCloseExportModal}
          initialSelectedIds={exportInitialSelectedIds}
        />
      </Suspense>

      <Suspense fallback={<div />}>
        <ImportModal
          show={showImportModal}
          handleClose={handleCloseImportModal}
          onSuccess={handleImportSuccess}
        />
      </Suspense>

      <Suspense fallback={<div />}>
        <ConfigUploadModal
          show={showConfigUploadModal}
          handleClose={handleCloseConfigUploadModal}
          onSuccess={handleConfigUploadSuccess}
          initialFileType={configUploadFileType}
        />
      </Suspense>

      <Suspense fallback={<div />}>
        <APIIntegrationModal
          show={showAPIIntegrationModal}
          handleClose={handleCloseAPIIntegrationModal}
          onSuccess={handleAPIIntegrationSuccess}
        />
      </Suspense>

      {showScanHistoryModal && (
        <Suspense fallback={null}>
          <AmassHistoryModal
            show={showScanHistoryModal}
            handleClose={handleCloseScanHistoryModal}
            scans={scanHistory}
            scopeTarget={activeTarget?.scope_target || ''}
            getResultLength={getResultLength}
          />
        </Suspense>
      )}

      {runHistoryModal && (
        <RunHistorySheet
          show
          onHide={() => setRunHistoryModal(null)}
          title={runHistoryModal.title}
          lead={runHistoryModal.lead}
          runs={runHistoryModal.runs}
          foundLabel={runHistoryModal.foundLabel}
          foundValue={runHistoryModal.foundValue}
          targetsValue={runHistoryModal.targetsValue}
          tableId={runHistoryModal.tableId}
          status={runHistoryModal.status}
          error={runHistoryModal.error}
          emptyTitle={`No ${runHistoryModal.title.replace(/ history$/, '')} runs yet`}
          emptyDescription="Start a scan to see run history here."
        />
      )}

      {amassResultsTab && (<Suspense fallback={null}><AmassResultsSheet
        show={Boolean(amassResultsTab)}
        onHide={handleCloseAmassResults}
        scopeTarget={activeTarget?.scope_target || ''}
        scan={resultRun(mostRecentAmassScan, amassScans)}
        subdomains={subdomains}
        dnsRecords={dnsRecords}
        cloudDomains={cloudDomains}
        initialTab={amassResultsTab}
      /></Suspense>)}

      {showInfraModal && (<Suspense fallback={null}><InfrastructureMapModal
        showInfraModal={showInfraModal}
        handleCloseInfraModal={handleCloseInfraModal}
        scanId={getLatestScanId(amassScans)}
        scopeTarget={activeTarget?.scope_target || ''}
      /></Suspense>)}

      {showAmassIntelResultsModal && (<Suspense fallback={null}><AmassIntelResultsModal
        showAmassIntelResultsModal={showAmassIntelResultsModal}
        handleCloseAmassIntelResultsModal={handleCloseAmassIntelResultsModal}
        amassIntelResults={resultRun(mostRecentAmassIntelScan, amassIntelScans)}
        setShowToast={setShowToast}
      /></Suspense>)}

      {showAmassIntelHistoryModal && (<Suspense fallback={null}><AmassIntelHistoryModal
        showAmassIntelHistoryModal={showAmassIntelHistoryModal}
        handleCloseAmassIntelHistoryModal={handleCloseAmassIntelHistoryModal}
        amassIntelScans={amassIntelScans}
      /></Suspense>)}

      {showHttpxResultsModal && (<Suspense fallback={null}><HttpxResultsModal
        showHttpxResultsModal={showHttpxResultsModal}
        handleCloseHttpxResultsModal={handleCloseHttpxResultsModal}
        httpxResults={resultRun(mostRecentHttpxScan, httpxScans)}
        onPopulateBurp={handleOpenToolsWithUrls}
      /></Suspense>)}

      {showGauResultsModal && (<Suspense fallback={null}><GauResultsModal
        showGauResultsModal={showGauResultsModal}
        handleCloseGauResultsModal={handleCloseGauResultsModal}
        gauResults={resultRun(mostRecentGauScan, gauScans)}
      /></Suspense>)}

      {showSublist3rResultsModal && (<Suspense fallback={null}><Sublist3rResultsModal
        showSublist3rResultsModal={showSublist3rResultsModal}
        handleCloseSublist3rResultsModal={handleCloseSublist3rResultsModal}
        sublist3rResults={resultRun(mostRecentSublist3rScan, sublist3rScans)}
      /></Suspense>)}

      {showAssetfinderResultsModal && (<Suspense fallback={null}><AssetfinderResultsModal
        showAssetfinderResultsModal={showAssetfinderResultsModal}
        handleCloseAssetfinderResultsModal={handleCloseAssetfinderResultsModal}
        assetfinderResults={resultRun(mostRecentAssetfinderScan, assetfinderScans)}
      /></Suspense>)}

      {showCTLResultsModal && (<Suspense fallback={null}><CTLResultsModal
        showCTLResultsModal={showCTLResultsModal}
        handleCloseCTLResultsModal={handleCloseCTLResultsModal}
        ctlResults={resultRun(mostRecentCTLScan, ctlScans)}
      /></Suspense>)}

      {showCTLCompanyResultsModal && (<Suspense fallback={null}><CTLCompanyResultsModal
        showCTLCompanyResultsModal={showCTLCompanyResultsModal}
        handleCloseCTLCompanyResultsModal={handleCloseCTLCompanyResultsModal}
        ctlCompanyResults={resultRun(mostRecentCTLCompanyScan, ctlCompanyScans)}
        setShowToast={setShowToast}
      /></Suspense>)}

      {showCTLCompanyHistoryModal && (<Suspense fallback={null}><CTLCompanyHistoryModal
        showCTLCompanyHistoryModal={showCTLCompanyHistoryModal}
        handleCloseCTLCompanyHistoryModal={handleCloseCTLCompanyHistoryModal}
        ctlCompanyScans={ctlCompanyScans}
      /></Suspense>)}

      {showCloudEnumResultsModal && (<Suspense fallback={null}><CloudEnumResultsModal
        showCloudEnumResultsModal={showCloudEnumResultsModal}
        handleCloseCloudEnumResultsModal={handleCloseCloudEnumResultsModal}
        cloudEnumResults={resultRun(mostRecentCloudEnumScan, cloudEnumScans)}
        setShowToast={setShowToast}
      /></Suspense>)}

      {showCloudEnumHistoryModal && (<Suspense fallback={null}><CloudEnumHistoryModal
        showCloudEnumHistoryModal={showCloudEnumHistoryModal}
        handleCloseCloudEnumHistoryModal={handleCloseCloudEnumHistoryModal}
        cloudEnumScans={cloudEnumScans}
      /></Suspense>)}

      {showAmassEnumCompanyResultsModal && (<Suspense fallback={null}><AmassEnumCompanyResultsModal
        show={showAmassEnumCompanyResultsModal}
        handleClose={handleCloseAmassEnumCompanyResultsModal}
        activeTarget={activeTarget}
        mostRecentAmassEnumCompanyScan={resultRun(mostRecentAmassEnumCompanyScan, amassEnumCompanyScans)}
      /></Suspense>)}

      {showAmassEnumCompanyHistoryModal && (<Suspense fallback={null}><AmassEnumCompanyHistoryModal
        show={showAmassEnumCompanyHistoryModal}
        handleClose={handleCloseAmassEnumCompanyHistoryModal}
        scans={amassEnumCompanyScans}
      /></Suspense>)}

      {showDNSxCompanyResultsModal && (<Suspense fallback={null}><DNSxCompanyResultsModal
        show={showDNSxCompanyResultsModal}
        handleClose={handleCloseDNSxCompanyResultsModal}
        activeTarget={activeTarget}
        mostRecentDNSxCompanyScan={resultRun(mostRecentDNSxCompanyScan, dnsxCompanyScans)}
      /></Suspense>)}

      {showDNSxCompanyHistoryModal && (<Suspense fallback={null}><DNSxCompanyHistoryModal
        show={showDNSxCompanyHistoryModal}
        handleClose={handleCloseDNSxCompanyHistoryModal}
        scans={dnsxCompanyScans}
      /></Suspense>)}

      {showSubfinderResultsModal && (<Suspense fallback={null}><SubfinderResultsModal
        showSubfinderResultsModal={showSubfinderResultsModal}
        handleCloseSubfinderResultsModal={handleCloseSubfinderResultsModal}
        subfinderResults={resultRun(mostRecentSubfinderScan, subfinderScans)}
      /></Suspense>)}

      {showShuffleDNSResultsModal && (<Suspense fallback={null}><ShuffleDNSResultsModal
        showShuffleDNSResultsModal={showShuffleDNSResultsModal}
        handleCloseShuffleDNSResultsModal={handleCloseShuffleDNSResultsModal}
        shuffleDNSResults={resultRun(mostRecentShuffleDNSScan, shuffleDNSScans)}
      /></Suspense>)}

      {showReconResultsModal && (<Suspense fallback={null}><ReconResultsModal
        showReconResultsModal={showReconResultsModal}
        handleCloseReconResultsModal={handleCloseReconResultsModal}
        amassResults={{ status: mostRecentAmassScan?.status, result: subdomains, execution_time: mostRecentAmassScan?.execution_time }}
        sublist3rResults={resultRun(mostRecentSublist3rScan, sublist3rScans)}
        assetfinderResults={resultRun(mostRecentAssetfinderScan, assetfinderScans)}
        gauResults={resultRun(mostRecentGauScan, gauScans)}
        ctlResults={resultRun(mostRecentCTLScan, ctlScans)}
        subfinderResults={resultRun(mostRecentSubfinderScan, subfinderScans)}
        shuffleDNSResults={resultRun(mostRecentShuffleDNSScan, shuffleDNSScans)}
        gospiderResults={resultRun(mostRecentGoSpiderScan, gospiderScans)}
        subdomainizerResults={resultRun(mostRecentSubdomainizerScan, subdomainizerScans)}
        cewlResults={resultRun(mostRecentShuffleDNSCustomScan, shuffleDNSCustomScans)}
      /></Suspense>)}

      {showUniqueSubdomainsModal && (<Suspense fallback={null}><UniqueSubdomainsModal
        showUniqueSubdomainsModal={showUniqueSubdomainsModal}
        handleCloseUniqueSubdomainsModal={handleCloseUniqueSubdomainsModal}
        consolidatedSubdomains={consolidatedSubdomains}
        setShowToast={setShowToast}
      /></Suspense>)}

      {showConfigureHttpxModal && (<Suspense fallback={null}><ConfigureHttpxModal
        show={showConfigureHttpxModal}
        handleClose={handleCloseConfigureHttpxModal}
        activeTarget={activeTarget}
        onSaveConfig={handleSaveHttpxConfig}
      /></Suspense>)}

      {showCeWLResultsModal && (<Suspense fallback={null}><CeWLResultsModal
        showCeWLResultsModal={showCeWLResultsModal}
        handleCloseCeWLResultsModal={handleCloseCeWLResultsModal}
        cewlResults={resultRun(mostRecentShuffleDNSCustomScan, shuffleDNSCustomScans)}
      /></Suspense>)}

      {showGoSpiderResultsModal && (<Suspense fallback={null}><GoSpiderResultsModal
        showGoSpiderResultsModal={showGoSpiderResultsModal}
        handleCloseGoSpiderResultsModal={handleCloseGoSpiderResultsModal}
        gospiderResults={resultRun(mostRecentGoSpiderScan, gospiderScans)}
      /></Suspense>)}

      {showSubdomainizerResultsModal && (<Suspense fallback={null}><SubdomainizerResultsModal
        showSubdomainizerResultsModal={showSubdomainizerResultsModal}
        handleCloseSubdomainizerResultsModal={handleCloseSubdomainizerResultsModal}
        subdomainizerResults={resultRun(mostRecentSubdomainizerScan, subdomainizerScans)}
      /></Suspense>)}

      <AppShell
        route={route}
        navigate={navigate}
        lastWorkspaceHash={lastWorkspaceHash}
        toolsInitialUrls={toolsInitialUrls}
        onToolsInitialUrlsUsed={clearToolsInitialUrls}
      >
        {activeTarget?.type === 'Company' && <CompanyWorkflow />}
        {activeTarget?.type === 'Wildcard' && <WildcardWorkflow />}
        {activeTarget?.type === 'URL' && <URLWorkflow />}
      </AppShell>
      <Suspense fallback={<div />}>
        <MetaDataModal
          showMetaDataModal={showMetaDataModal}
          handleCloseMetaDataModal={handleCloseMetaDataModal}
          metaDataResults={mostRecentMetaDataScan}
          targetURLs={targetURLs}
          loading={metaDataQuery.isLoading}
          error={metaDataQuery.isLoadingError ? metaDataQuery.error : null}
          setTargetURLs={setMetaDataTargetURLs}
          fetchScopeTargets={fetchScopeTargets}
          onPopulateBurp={handleOpenToolsWithUrls}
        />
      </Suspense>
      <Suspense fallback={<div />}>
        <ConfigureMetaDataModal
          key={activeTarget?.id}
          show={showConfigureMetaDataModal}
          handleClose={handleCloseConfigureMetaDataModal}
          activeTarget={activeTarget}
          targetURLs={configureMetaDataQuery.data}
          loading={configureMetaDataQuery.isLoading}
          error={configureMetaDataQuery.isLoadingError ? configureMetaDataQuery.error : null}
          onSaveConfig={handleSaveMetaDataConfig}
          currentConfig={activeTarget ? metaDataScanConfigs[activeTarget.id] : null}
        />
      </Suspense>
      <Suspense fallback={<div />}>
        <ROIReport
          show={showROIReport}
          onHide={handleCloseROIReport}
          targetURLs={targetURLs}
          loading={roiReportQuery.isLoading}
          error={roiReportQuery.isLoadingError ? roiReportQuery.error : null}
          setTargetURLs={setRoiTargetURLs}
          fetchScopeTargets={fetchScopeTargets}
        />
      </Suspense>
      {showAutoScanHistoryModal && (
        <Suspense fallback={null}>
          <AutoScanHistoryModal
            show={showAutoScanHistoryModal}
            handleClose={handleCloseAutoScanHistoryModal}
            sessions={autoScanSessions}
            scopeTarget={activeTarget?.scope_target || ''}
          />
        </Suspense>
      )}

      {showMetabigorCompanyResultsModal && (<Suspense fallback={null}><MetabigorCompanyResultsModal
        showMetabigorCompanyResultsModal={showMetabigorCompanyResultsModal}
        handleCloseMetabigorCompanyResultsModal={handleCloseMetabigorCompanyResultsModal}
        metabigorCompanyResults={resultRun(mostRecentMetabigorCompanyScan, metabigorCompanyScans)}
        setShowToast={setShowToast}
      /></Suspense>)}

      {showMetabigorCompanyHistoryModal && (<Suspense fallback={null}><MetabigorCompanyHistoryModal
        showMetabigorCompanyHistoryModal={showMetabigorCompanyHistoryModal}
        handleCloseMetabigorCompanyHistoryModal={handleCloseMetabigorCompanyHistoryModal}
        metabigorCompanyScans={metabigorCompanyScans}
      /></Suspense>)}

      {showGoogleDorkingResultsModal && (<Suspense fallback={null}><ManualDomainResultsModal
        show={showGoogleDorkingResultsModal}
        onHide={handleCloseGoogleDorkingResultsModal}
        source="google_dorking"
        scopeTarget={activeTarget?.scope_target || ''}
        domains={googleDorkingDomains}
        onDeleteDomain={deleteGoogleDorkingDomain}
        onOpenManualTool={handleOpenGoogleDorkingManualModal}
      /></Suspense>)}

      {showReverseWhoisResultsModal && (<Suspense fallback={null}><ManualDomainResultsModal
        show={showReverseWhoisResultsModal}
        onHide={handleCloseReverseWhoisResultsModal}
        source="reverse_whois"
        scopeTarget={activeTarget?.scope_target || ''}
        domains={reverseWhoisDomains}
        onDeleteDomain={deleteReverseWhoisDomain}
        onOpenManualTool={handleOpenReverseWhoisManualModal}
      /></Suspense>)}

      <Suspense fallback={<div />}>
        <GoogleDorkingModal
          show={showGoogleDorkingManualModal}
          handleClose={handleCloseGoogleDorkingManualModal}
        companyName={activeTarget?.scope_target || ''}
        onDomainAdd={handleGoogleDorkingDomainAdd}
        error={googleDorkingError}
        onClearError={() => setGoogleDorkingError('')}
        />
      </Suspense>

      {showReverseWhoisManualModal && (<Suspense fallback={null}><ReverseWhoisModal
        show={showReverseWhoisManualModal}
        handleClose={handleCloseReverseWhoisManualModal}
        companyName={activeTarget?.scope_target || ''}
        onDomainAdd={handleReverseWhoisDomainAdd}
        error={reverseWhoisError}
        onClearError={() => setReverseWhoisError('')}
      /></Suspense>)}

      {showSecurityTrailsCompanyResultsModal && (
        <Suspense fallback={null}><SecurityTrailsCompanyResultsModal
          show={showSecurityTrailsCompanyResultsModal}
          handleClose={handleCloseSecurityTrailsCompanyResultsModal}
          scan={resultRun(mostRecentSecurityTrailsCompanyScan, securityTrailsCompanyScans)}
        /></Suspense>
      )}

      {showSecurityTrailsCompanyHistoryModal && (<Suspense fallback={null}><SecurityTrailsCompanyHistoryModal
        show={showSecurityTrailsCompanyHistoryModal}
        handleClose={handleCloseSecurityTrailsCompanyHistoryModal}
        scans={securityTrailsCompanyScans}
      /></Suspense>)}

      {showCensysCompanyResultsModal && (<Suspense fallback={null}><CensysCompanyResultsModal
        show={showCensysCompanyResultsModal}
        handleClose={handleCloseCensysCompanyResultsModal}
        scan={resultRun(mostRecentCensysCompanyScan, censysCompanyScans)}
        setShowToast={setShowToast}
      /></Suspense>)}

      {showCensysCompanyHistoryModal && (<Suspense fallback={null}><CensysCompanyHistoryModal
        show={showCensysCompanyHistoryModal}
        handleClose={handleCloseCensysCompanyHistoryModal}
        scans={censysCompanyScans}
      /></Suspense>)}
      {showGitHubReconResultsModal && (<Suspense fallback={null}><GitHubReconResultsModal
        show={showGitHubReconResultsModal}
        handleClose={handleCloseGitHubReconResultsModal}
        scan={resultRun(mostRecentGitHubReconScan, gitHubReconScans)}
        setShowToast={setShowToast}
      /></Suspense>)}
      {showGitHubReconHistoryModal && (<Suspense fallback={null}><GitHubReconHistoryModal
        show={showGitHubReconHistoryModal}
        handleClose={handleCloseGitHubReconHistoryModal}
        scans={gitHubReconScans}
      /></Suspense>)}
      {showShodanCompanyResultsModal && (<Suspense fallback={null}><ShodanCompanyResultsModal
        show={showShodanCompanyResultsModal}
        handleClose={handleCloseShodanCompanyResultsModal}
        scan={resultRun(mostRecentShodanCompanyScan, shodanCompanyScans)}
        setShowToast={setShowToast}
      /></Suspense>)}
      {showShodanCompanyHistoryModal && (<Suspense fallback={null}><ShodanCompanyHistoryModal
        show={showShodanCompanyHistoryModal}
        handleClose={handleCloseShodanCompanyHistoryModal}
        scans={shodanCompanyScans}
      /></Suspense>)}
      {showAddWildcardTargetsModal && (<Suspense fallback={null}><AddWildcardTargetsModal
        show={showAddWildcardTargetsModal}
        handleClose={handleCloseAddWildcardTargetsModal}
        consolidatedCompanyDomains={consolidatedCompanyDomains}
        onAddWildcardTarget={handleAddWildcardTarget}
        scopeTargets={scopeTargets}
        fetchScopeTargets={fetchScopeTargets}
        investigateResults={mostRecentInvestigateScan?.result ? JSON.parse(mostRecentInvestigateScan.result) : []}
      /></Suspense>)}
      {trimKind && (<Suspense fallback={null}><TrimRecordsModal
        show={Boolean(trimKind)}
        onHide={handleCloseTrimRecordsModal}
        activeTarget={activeTarget}
        initialKind={trimKind}
        onRecordsDeleted={handleDomainsDeleted}
      /></Suspense>)}
      {showLiveWebServersResultsModal && (<Suspense fallback={null}><LiveWebServersResultsModal
        show={showLiveWebServersResultsModal}
        onHide={handleCloseLiveWebServersResultsModal}
        activeTarget={activeTarget}
        consolidatedNetworkRanges={consolidatedNetworkRanges}
        mostRecentIPPortScan={mostRecentIPPortScan}
        onPopulateBurp={handleOpenToolsWithUrls}
      /></Suspense>)}
      {showAmassEnumConfigModal && (<Suspense fallback={null}><AmassEnumConfigModal
        show={showAmassEnumConfigModal}
        handleClose={handleCloseAmassEnumConfigModal}
        activeTarget={activeTarget}
        consolidatedCompanyDomains={consolidatedCompanyDomains}
        onSaveConfig={handleAmassEnumConfigSave}
      /></Suspense>)}
      {showDNSxConfigModal && (<Suspense fallback={null}><DNSxConfigModal
        show={showDNSxConfigModal}
        handleClose={handleCloseDNSxConfigModal}
        activeTarget={activeTarget}
        scopeTargets={scopeTargets}
        consolidatedCompanyDomains={consolidatedCompanyDomains}
        onSaveConfig={handleDNSxConfigSave}
      /></Suspense>)}

      {showCloudEnumConfigModal && (<Suspense fallback={null}><CloudEnumConfigModal
        key={activeTarget?.id}
        show={showCloudEnumConfigModal}
        handleClose={handleCloseCloudEnumConfigModal}
        activeTarget={activeTarget}
        onSaveConfig={handleCloudEnumConfigSave}
      /></Suspense>)}

      {showNucleiConfigModal && (<Suspense fallback={null}><NucleiConfigModal
        key={activeTarget?.id}
        show={showNucleiConfigModal}
        handleClose={handleCloseNucleiConfigModal}
        activeTarget={activeTarget}
        onSaveConfig={handleNucleiConfigSave}
        mode="company"
      /></Suspense>)}

      {showWildcardNucleiConfigModal && (<Suspense fallback={null}><NucleiConfigModal
        key={activeTarget?.id}
        show={showWildcardNucleiConfigModal}
        handleClose={handleCloseWildcardNucleiConfigModal}
        activeTarget={activeTarget}
        onSaveConfig={handleWildcardNucleiConfigSave}
        autoTargets={wildcardNucleiConfig?.autoTargets ? wildcardNucleiConfig.targets : []}
        mode="wildcard"
      /></Suspense>)}

      {showKatanaCompanyConfigModal && (<Suspense fallback={null}><KatanaCompanyConfigModal
        show={showKatanaCompanyConfigModal}
        handleClose={handleCloseKatanaCompanyConfigModal}
        activeTarget={activeTarget}
        consolidatedCompanyDomains={consolidatedCompanyDomains}
        onSaveConfig={handleKatanaCompanyConfigSave}
      /></Suspense>)}

      {showKatanaCompanyResultsModal && (<Suspense fallback={null}><KatanaCompanyResultsModal
        show={showKatanaCompanyResultsModal}
        handleClose={handleCloseKatanaCompanyResultsModal}
        activeTarget={activeTarget}
        mostRecentKatanaCompanyScan={mostRecentKatanaCompanyScan}
      /></Suspense>)}

      {showKatanaCompanyHistoryModal && (<Suspense fallback={null}><KatanaCompanyHistoryModal
        show={showKatanaCompanyHistoryModal}
        handleClose={handleCloseKatanaCompanyHistoryModal}
        scans={katanaCompanyScans}
      /></Suspense>)}

      {crawlerResultsTool && (<Suspense fallback={null}><CrawlerResultsSheet
        show={Boolean(crawlerResultsTool)}
        onHide={() => setCrawlerResultsTool(null)}
        activeTarget={activeTarget}
        tool={crawlerResultsTool}
        scan={
          crawlerResultsTool === 'katana'
            ? mostRecentKatanaURLScan
            : crawlerResultsTool === 'waybackurls'
              ? mostRecentWaybackURLsScan
              : crawlerResultsTool === 'gospider'
                ? mostRecentGoSpiderURLScan
                : mostRecentGAUURLScan
        }
      /></Suspense>)}

      {showLinkFinderURLResultsModal && (<Suspense fallback={null}><LinkFinderURLResultsModal
        show={showLinkFinderURLResultsModal}
        handleClose={handleCloseLinkFinderURLResultsModal}
        activeTarget={activeTarget}
        mostRecentLinkFinderURLScan={mostRecentLinkFinderURLScan}
      /></Suspense>)}

      {showArjunConfigModal && (<Suspense fallback={null}><ArjunConfigModal
        key={activeTarget?.id}
        show={showArjunConfigModal}
        handleClose={handleCloseArjunConfigModal}
        activeTarget={activeTarget}
      /></Suspense>)}

      {showArjunResultsModal && (<Suspense fallback={null}><ArjunResultsModal
        show={showArjunResultsModal}
        handleClose={handleCloseArjunResultsModal}
        activeTarget={activeTarget}
        mostRecentArjunScan={mostRecentArjunScan}
      /></Suspense>)}

      {showX8ConfigModal && (<Suspense fallback={null}><X8ConfigModal
        key={activeTarget?.id}
        show={showX8ConfigModal}
        handleClose={handleCloseX8ConfigModal}
        activeTarget={activeTarget}
      /></Suspense>)}

      {showX8ResultsModal && (<Suspense fallback={null}><X8ResultsModal
        show={showX8ResultsModal}
        handleClose={handleCloseX8ResultsModal}
        activeTarget={activeTarget}
        mostRecentX8Scan={mostRecentX8Scan}
      /></Suspense>)}

      {showFFUFURLResultsModal && (<Suspense fallback={null}><FFUFURLResultsModal
        show={showFFUFURLResultsModal}
        handleClose={handleCloseFFUFURLResultsModal}
        activeTarget={activeTarget}
        mostRecentFFUFURLScan={mostRecentFFUFURLScan}
        // Dismissing findings inside the modal changes the numbers the card is showing. Without this
        // the card kept the count it fetched when the target was selected, so triaging a page of noise
        // left the card advertising findings the list no longer contains.
        onFindingsChanged={loadFuzzFindingCount}
      /></Suspense>)}

      {showWAFProbeResultsModal && (<Suspense fallback={null}><WAFProbeResultsModal
        show={showWAFProbeResultsModal}
        handleClose={handleCloseWAFProbeResultsModal}
        activeTarget={activeTarget}
        mostRecentWAFProbeScan={mostRecentWAFProbeScan}
        wafProbeScans={wafProbeScans}
      /></Suspense>)}

      {showWAFProbeConfigModal && (<Suspense fallback={null}><WAFProbeConfigModal
        key={activeTarget?.id}
        show={showWAFProbeConfigModal}
        handleClose={() => setShowWAFProbeConfigModal(false)}
        activeTarget={activeTarget}
        // Saving is the only thing that changes the configured count, so the card is refreshed here
        // rather than polled.
        onSaved={() => void loadWAFProbeTargetCount()}
        onRunNow={(cfg) => startWAFProbeScan(cfg)}
      /></Suspense>)}

      {!!crawlerConfigTool && (<Suspense fallback={null}><CrawlerConfigModal
        key={activeTarget?.id}
        show={!!crawlerConfigTool}
        handleClose={() => setCrawlerConfigTool(null)}
        activeTarget={activeTarget}
        tool={crawlerConfigTool}
        onSaved={() => fetchArchiveHostCounts()}
      /></Suspense>)}

      {showApplicationQuestionsModal && (<Suspense fallback={null}><ApplicationQuestionsModal
        show={showApplicationQuestionsModal}
        handleClose={handleCloseApplicationQuestionsModal}
        activeTarget={activeTarget}
      /></Suspense>)}

      {showMechanismsModal && (<Suspense fallback={null}><MechanismsModal
        show={showMechanismsModal}
        handleClose={handleCloseMechanismsModal}
        activeTarget={activeTarget}
      /></Suspense>)}

      {showNotableObjectsModal && (<Suspense fallback={null}><NotableObjectsModal
        show={showNotableObjectsModal}
        handleClose={handleCloseNotableObjectsModal}
        activeTarget={activeTarget}
      /></Suspense>)}

      {showSecurityControlsModal && (<Suspense fallback={null}><SecurityControlsModal
        show={showSecurityControlsModal}
        handleClose={handleCloseSecurityControlsModal}
        activeTarget={activeTarget}
      /></Suspense>)}

      {showThreatModelModal && (<Suspense fallback={null}><ThreatModelModal
        show={showThreatModelModal}
        handleClose={handleCloseThreatModelModal}
        activeTarget={activeTarget}
        mechanisms={mechanismsForThreatModel}
        notableObjects={notableObjectsForThreatModel}
        securityControls={securityControlsForThreatModel}
      /></Suspense>)}

      {showRecordAuthFlowsModal && (<Suspense fallback={null}><RecordAuthFlowsModal
        show={showRecordAuthFlowsModal}
        handleClose={handleCloseRecordAuthFlowsModal}
        scopeTargetId={activeTarget?.id}
        scopeTargetUrl={activeTarget?.scope_target}
      /></Suspense>)}

      {showManualAuthFlowModal && (<Suspense fallback={null}><ManualAuthFlowModal
        show={showManualAuthFlowModal}
        handleClose={handleCloseManualAuthFlowModal}
        scopeTargetId={activeTarget?.id}
        scopeTargetUrl={activeTarget?.scope_target}
      /></Suspense>)}

      {showManageSessionsModal && (<Suspense fallback={null}><ManageSessionsModal
        show={showManageSessionsModal}
        handleClose={handleCloseManageSessionsModal}
        scopeTargetId={activeTarget?.id}
        scopeTargetUrl={activeTarget?.scope_target}
      /></Suspense>)}

      {showSessionInvestigateModal && (<Suspense fallback={null}><SessionInvestigateModal
        show={showSessionInvestigateModal}
        handleClose={handleCloseSessionInvestigateModal}
        scopeTargetId={activeTarget?.id}
        scopeTargetUrl={activeTarget?.scope_target}
      /></Suspense>)}

      {showRefreshSessionModal && (<Suspense fallback={null}><RefreshSessionModal
        show={showRefreshSessionModal}
        handleClose={handleCloseRefreshSessionModal}
        onManageSessions={() => { handleCloseRefreshSessionModal(); handleOpenManageSessionsModal(); }}
        scopeTargetId={activeTarget?.id}
        scopeTargetUrl={activeTarget?.scope_target}
      /></Suspense>)}

      {showClientIdentityPatternsModal && (<Suspense fallback={null}><ClientIdentityPatternsModal
        show={showClientIdentityPatternsModal}
        handleClose={handleCloseClientIdentityModal}
        scopeTargetId={activeTarget?.id}
        scopeTargetUrl={activeTarget?.scope_target}
      /></Suspense>)}

      {showPolicyAccessModal && (<Suspense fallback={null}><PolicyAccessModal
        show={showPolicyAccessModal}
        handleClose={handleClosePolicyAccessModal}
        scopeTargetId={activeTarget?.id}
      /></Suspense>)}

      {showRoleAccessModal && (<Suspense fallback={null}><RoleAccessModal
        show={showRoleAccessModal}
        handleClose={handleCloseRoleAccessModal}
        scopeTargetId={activeTarget?.id}
      /></Suspense>)}

      {showDiscretionaryAccessModal && (<Suspense fallback={null}><DiscretionaryAccessModal
        show={showDiscretionaryAccessModal}
        handleClose={handleCloseDiscretionaryAccessModal}
        scopeTargetId={activeTarget?.id}
      /></Suspense>)}

      {showPossibleAttacksModal && (<Suspense fallback={null}><PossibleAttacksModal
        show={showPossibleAttacksModal}
        handleClose={handleClosePossibleAttacksModal}
        category={possibleAttacksCategory}
      /></Suspense>)}

      {showManualCrawlResultsModal && (<Suspense fallback={null}><ManualCrawlResultsModal
        show={showManualCrawlResultsModal}
        onHide={handleCloseManualCrawlResultsModal}
        scopeTargetId={activeTarget?.id}
      /></Suspense>)}

      {showExtensionInstallModal && (<Suspense fallback={null}><ExtensionInstallModal
        show={showExtensionInstallModal}
        onHide={handleCloseExtensionInstallModal}
      /></Suspense>)}

      {showManageEndpointsModal && (<Suspense fallback={null}><ManageEndpointsModal
        show={showManageEndpointsModal}
        onHide={handleCloseManageEndpointsModal}
        scopeTargetId={activeTarget?.id}
      /></Suspense>)}

      {showEndpointScanResultsModal && (<Suspense fallback={null}><EndpointScanResultsModal
        show={showEndpointScanResultsModal}
        handleClose={handleCloseEndpointScanResultsModal}
        scopeTargetId={activeTarget?.id}
      /></Suspense>)}

      {showFFUFConfigModal && (<Suspense fallback={null}><FFUFConfigModal
        show={showFFUFConfigModal}
        handleClose={handleCloseFFUFConfigModal}
        activeTarget={activeTarget}
      /></Suspense>)}

      {showFFUFSettingsModal && (<Suspense fallback={null}><FFUFSettingsModal
        show={showFFUFSettingsModal}
        handleClose={handleCloseFFUFSettingsModal}
        activeTarget={activeTarget}
      /></Suspense>)}

      {showAddAttackVectorModal && (<Suspense fallback={null}><AddAttackVectorModal
        show={showAddAttackVectorModal}
        handleClose={() => setShowAddAttackVectorModal(false)}
        activeTarget={activeTarget}
        onAdded={loadAttackVectorCounts}
      /></Suspense>)}

      {showAttackVectorsModal && (<Suspense fallback={null}><AttackVectorsModal
        show={showAttackVectorsModal}
        handleClose={() => setShowAttackVectorsModal(false)}
        activeTarget={activeTarget}
        onChanged={loadAttackVectorCounts}
      /></Suspense>)}

      {showAttackVectorConfigureModal && (<Suspense fallback={null}><AttackVectorConfigureModal
        show={showAttackVectorConfigureModal}
        handleClose={() => setShowAttackVectorConfigureModal(false)}
        activeTarget={activeTarget}
      /></Suspense>)}

      {showPointersModal && (<Suspense fallback={null}><PointersModal
        show={showPointersModal}
        handleClose={() => setShowPointersModal(false)}
        activeTarget={activeTarget}
      /></Suspense>)}

      {/* The other half of Pointers: what the classifiers did NOT answer, and the named reason for
          each one. It refreshes the card's line on close, because a re-run started from inside it
          is a run the card must not keep describing in the past tense. */}
      {showTriageRunModal && (<Suspense fallback={null}><TriageRunModal
        show={showTriageRunModal}
        handleClose={() => { setShowTriageRunModal(false); loadTriageRunStatus(); }}
        activeTarget={activeTarget}
      /></Suspense>)}

      {/* The Request Flow Replay modals. One tabbed modal until now; separate modals because the flow
          view has to be able to hand a request to the repeater, and a tab cannot open another tab
          without taking the first one's state down with it. Detect Flows is no longer among them: its
          configuration moved into Configure and it now runs straight from the card. */}
      {showFlowConfigureModal && (<Suspense fallback={null}><FlowConfigureModal
        show={showFlowConfigureModal}
        handleClose={() => setShowFlowConfigureModal(false)}
        activeTarget={activeTarget}
      /></Suspense>)}

      {/* Same reason as the flow list above: this is where BUILT flows are created, renamed and
          deleted, so the threat-mapping picker is re-read on close rather than left a version
          behind. */}
      {showRequestFlowBuilderModal && (<Suspense fallback={null}><RequestFlowBuilderModal
        show={showRequestFlowBuilderModal}
        handleClose={() => { setShowRequestFlowBuilderModal(false); fetchThreatFlowChoices(); }}
        activeTarget={activeTarget}
        initialFlowId={builderInitialFlowId}
      /></Suspense>)}

      {/* initialCaptureId and initialRawRequest are the receiving end of the handover: an id for a
          request that is in the crawl corpus, bytes for one that is not. Neither is cleared on
          close: the modal clears its own pending handover when it hides, so clearing it here as
          well would be a second state change racing the first, and the next open from a button
          clears both anyway. */}
      {showReplayRequestsModal && (<Suspense fallback={null}><ReplayRequestsModal
        show={showReplayRequestsModal}
        handleClose={() => setShowReplayRequestsModal(false)}
        activeTarget={activeTarget}
        initialCaptureId={repeaterCaptureId}
        initialRawRequest={repeaterRawRequest}
      /></Suspense>)}

      {/* The flow list is re-read on close because this modal is where flows are NAMED, built and
          deleted. Without it the threat-mapping picker would keep offering a flow that no longer
          exists, and a flow the operator just named would still be listed under the server's
          placeholder until the page was reloaded. */}
      {showRequestFlowsModal && (<Suspense fallback={null}><RequestFlowsModal
        show={showRequestFlowsModal}
        handleClose={() => { setShowRequestFlowsModal(false); fetchThreatFlowChoices(); }}
        activeTarget={activeTarget}
        onOpenInRepeater={handleOpenCaptureInRepeater}
        onEditAsFlow={handleEditDetectedFlowAsFlow}
      /></Suspense>)}

      {/* Reloaded on close because saving a setting can change how many vectors are eligible: turning
          on skipReflectionPath takes every path vector out of the run, and the card has to say so. */}
      {showVectorConfigModal && (<Suspense fallback={null}><VectorToolConfigModal
        show={showVectorConfigModal}
        handleClose={() => {
          setShowVectorConfigModal(false);
          if (vectorTool) loadVectorToolStatus(vectorTool.key);
        }}
        activeTarget={activeTarget}
        tool={vectorTool}
        category={vectorTool ? VECTOR_TOOL_CATEGORY.get(vectorTool.key) : undefined}
        onSaved={() => {
          if (vectorTool) loadVectorToolStatus(vectorTool.key);
        }}
      /></Suspense>)}

      {wildcardConfigTool !== null && (<Suspense fallback={null}><WildcardToolConfigModal
        show={wildcardConfigTool !== null}
        handleClose={() => setWildcardConfigTool(null)}
        activeTarget={activeTarget}
        tool={wildcardConfigTool}
        onDelegate={(store) => {
          // A tool that already HAS a wired configuration store is linked to, never re-implemented.
          // httpx_configs is the case: a second httpx vocabulary would be the drift this whole design
          // exists to prevent.
          if (store === 'httpx_configs') {
            setWildcardConfigTool(null);
            handleOpenConfigureHttpxModal();
          }
        }}
      /></Suspense>)}

      {/* The Company workflow's generic tool configuration. Same design as the Wildcard modal above:
          it renders the server's vocabulary and keeps no list of its own, so this screen and the MCP
          company tool cannot drift apart. Used by Amass Intel, Metabigor and Nuclei's Settings
          button; the three tools that already own a target picker carry their settings as extra tabs
          inside that picker instead. */}
      {companyConfigTool !== null && (<Suspense fallback={null}><CompanyToolConfigModal
        show={companyConfigTool !== null}
        handleClose={() => setCompanyConfigTool(null)}
        activeTarget={activeTarget}
        tool={companyConfigTool}
      /></Suspense>)}

      {showIPPortScanConfigModal && (<Suspense fallback={null}><IPPortScanConfigModal
        show={showIPPortScanConfigModal}
        handleClose={() => setShowIPPortScanConfigModal(false)}
        activeTarget={activeTarget}
        // Removing a range at the source is the only thing that really changes what this scan
        // touches, so the modal links to the screen that does it rather than growing a tick box the
        // runner would not read.
        onTrimNetworkRanges={handleTrimNetworkRanges}
      /></Suspense>)}

      {showVectorResultsModal && (<Suspense fallback={null}><VectorToolResultsModal
        show={showVectorResultsModal}
        handleClose={() => setShowVectorResultsModal(false)}
        activeTarget={activeTarget}
        tool={vectorTool}
        category={vectorTool ? VECTOR_TOOL_CATEGORY.get(vectorTool.key) : undefined}
        // Findings carry the request the scanner sent. This is the way from one to the repeater
        // with those bytes in the editor, and nothing sent until the operator presses Replay.
        onSendToRepeater={handleOpenRawRequestInRepeater}
      /></Suspense>)}

      {showExploreAttackSurfaceModal && (<Suspense fallback={null}><ExploreAttackSurfaceModal
        show={showExploreAttackSurfaceModal}
        handleClose={handleCloseExploreAttackSurfaceModal}
        activeTarget={activeTarget}
      /></Suspense>)}

      {showManageAttackSurfaceModal && (<Suspense fallback={null}><ManageAttackSurfaceModal
        show={showManageAttackSurfaceModal}
        handleClose={handleCloseManageAttackSurfaceModal}
        activeTarget={activeTarget}
        onAssetChange={handleAttackSurfaceAssetChange}
      /></Suspense>)}

      {showAttackSurfaceVisualizationModal && (<Suspense fallback={null}><AttackSurfaceVisualizationModal
         show={showAttackSurfaceVisualizationModal}
         onHide={handleCloseAttackSurfaceVisualizationModal}
         scopeTargetId={activeTarget?.id}
         scopeTargetName={activeTarget?.scope_target}
       /></Suspense>)}
      {showNucleiResultsModal && (<Suspense fallback={null}><NucleiResultsModal
        show={showNucleiResultsModal}
        handleClose={handleCloseNucleiResultsModal}
        scan={activeNucleiScan}
        scans={nucleiScans}
        activeNucleiScan={activeNucleiScan}
        setActiveNucleiScan={setActiveNucleiScan}
        setShowToast={setShowToast}
      /></Suspense>)}

      {showNucleiHistoryModal && (<Suspense fallback={null}><NucleiHistoryModal
        show={showNucleiHistoryModal}
        handleClose={handleCloseNucleiHistoryModal}
        scans={nucleiScans}
        scopeTarget={activeTarget?.scope_target || ''}
        onOpenRun={(run) => {
          setActiveNucleiScan(run);
          handleCloseNucleiHistoryModal();
          setShowNucleiResultsModal(true);
        }}
      /></Suspense>)}

      {showWildcardNucleiResultsModal && (<Suspense fallback={null}><NucleiResultsModal
        show={showWildcardNucleiResultsModal}
        handleClose={handleCloseWildcardNucleiResultsModal}
        scan={activeWildcardNucleiScan}
        scans={wildcardNucleiScans}
        activeNucleiScan={activeWildcardNucleiScan}
        setActiveNucleiScan={setActiveWildcardNucleiScan}
        setShowToast={setShowToast}
      /></Suspense>)}

      {showWildcardNucleiHistoryModal && (<Suspense fallback={null}><NucleiHistoryModal
        show={showWildcardNucleiHistoryModal}
        handleClose={handleCloseWildcardNucleiHistoryModal}
        scans={wildcardNucleiScans}
        scopeTarget={activeTarget?.scope_target || ''}
        onOpenRun={(run) => {
          setActiveWildcardNucleiScan(run);
          handleCloseWildcardNucleiHistoryModal();
          setShowWildcardNucleiResultsModal(true);
        }}
      /></Suspense>)}

      {/* Reached from the header rather than a target card, so it takes the whole target list and
          picks its own. handleClose only flips the flag: the modal guards unsaved edits itself. */}
      {showNotesModal && (<Suspense fallback={null}><NotesModal
        show={showNotesModal}
        handleClose={() => setShowNotesModal(false)}
        scopeTargets={scopeTargets}
        activeTarget={activeTarget}
      /></Suspense>)}

    </WorkspaceContext.Provider>
      </ActivityProvider>
      </ToolPreferencesProvider>
    </ScanStateProvider>
  );
}

export default App;