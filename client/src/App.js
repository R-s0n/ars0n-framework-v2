import { useState, useEffect, useRef, useCallback, useMemo, lazy, Suspense } from 'react';
import { MdCopyAll, MdCheckCircle, MdWarning } from './components/ui/icons';
import { useQueryClient } from '@tanstack/react-query';
import useTargetURLs, { targetURLsKey } from './hooks/useTargetURLs.js';
import { cancelAllScanPolls } from './utils/scanPolling.js';
import { DEFAULT_NUCLEI_TEMPLATES, DEFAULT_NUCLEI_SEVERITIES } from './utils/nucleiDefaults';
import { getHttpxResultsCount, calculateEstimatedScanTime } from './utils/scanMetrics.js';
import Ars0nFrameworkHeader from './components/ars0nFrameworkHeader.js';
import { confirmDialog } from './components/ui';
import ManageScopeTargets from './components/manageScopeTargets.js';
import ThreatFlowLinks, { linkWriteAction } from './components/ThreatFlowLinks.js';
import ThreatNotes from './components/ThreatNotes.js';
import fetchAmassScans from './utils/fetchAmassScans.js';
import {
  Container,
  Fade,
  Card,
  Row,
  Col,
  Button,
  ListGroup,
  Modal,
  Table,
  Toast,
  ToastContainer,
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

// Add DNSx imports
import { initiateDNSxCompanyScan } from './utils/initiateDNSxCompanyScan.js';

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
import AttackToolCard from './components/AttackToolCard';
import { ATTACK_TOOL_SECTIONS } from './data/attackTools';
import { WIRED_CATEGORIES } from './data/wiredCategories';


import { normalizeTriageStatus, triageCardLine } from './utils/triageCardHelpers';
import { summariseSessionTtl } from './utils/sessionCardHelpers';
const lazyNamed = (loader, exportName) => lazy(() => loader().then((m) => ({ default: m[exportName] })));
const AddScopeTargetModal = lazy(() => import('./modals/addScopeTargetModal.js'));
const SelectActiveScopeTargetModal = lazy(() => import('./modals/selectActiveScopeTargetModal.js'));
const DNSRecordsModal = lazyNamed(() => import('./modals/amassModals.js'), 'DNSRecordsModal');
const SubdomainsModal = lazyNamed(() => import('./modals/amassModals.js'), 'SubdomainsModal');
const CloudDomainsModal = lazyNamed(() => import('./modals/amassModals.js'), 'CloudDomainsModal');
const InfrastructureMapModal = lazyNamed(() => import('./modals/amassModals.js'), 'InfrastructureMapModal');
const AmassIntelResultsModal = lazyNamed(() => import('./modals/amassIntelModals.js'), 'AmassIntelResultsModal');
const AmassIntelHistoryModal = lazyNamed(() => import('./modals/amassIntelModals.js'), 'AmassIntelHistoryModal');
const HttpxResultsModal = lazyNamed(() => import('./modals/httpxModals.js'), 'HttpxResultsModal');
const GauResultsModal = lazyNamed(() => import('./modals/gauModals.js'), 'GauResultsModal');
const Sublist3rResultsModal = lazyNamed(() => import('./modals/sublist3rModals.js'), 'Sublist3rResultsModal');
const AssetfinderResultsModal = lazyNamed(() => import('./modals/assetfinderModals.js'), 'AssetfinderResultsModal');
const SubfinderResultsModal = lazyNamed(() => import('./modals/subfinderModals.js'), 'SubfinderResultsModal');
const ShuffleDNSResultsModal = lazyNamed(() => import('./modals/shuffleDNSModals.js'), 'ShuffleDNSResultsModal');
const ScreenshotResultsModal = lazy(() => import('./modals/ScreenshotResultsModal.js'));
const SettingsModal = lazy(() => import('./modals/SettingsModal.js'));
const ToolsModal = lazy(() => import('./modals/ToolsModal.js'));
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
const APIKeysConfigModal = lazy(() => import('./modals/APIKeysConfigModal.js'));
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
const GlobalScansModal = lazy(() => import('./modals/GlobalScansModal.js'));
const TrimRootDomainsModal = lazy(() => import('./modals/TrimRootDomainsModal.js'));
const TrimNetworkRangesModal = lazy(() => import('./modals/TrimNetworkRangesModal.js'));
const LiveWebServersResultsModal = lazy(() => import('./modals/LiveWebServersResultsModal.js'));
const AmassEnumConfigModal = lazy(() => import('./modals/AmassEnumConfigModal.js'));
const ConfigureHttpxModal = lazy(() => import('./modals/ConfigureHttpxModal.js'));
const AmassIntelConfigModal = lazy(() => import('./modals/AmassIntelConfigModal.js'));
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
const KatanaURLResultsModal = lazyNamed(() => import('./modals/KatanaURLResultsModal'), 'KatanaURLResultsModal');
const LinkFinderURLResultsModal = lazyNamed(() => import('./modals/LinkFinderURLResultsModal'), 'LinkFinderURLResultsModal');
const WaybackURLsResultsModal = lazyNamed(() => import('./modals/WaybackURLsResultsModal'), 'WaybackURLsResultsModal');
const GAUURLResultsModal = lazyNamed(() => import('./modals/GAUURLResultsModal'), 'GAUURLResultsModal');
const GoSpiderURLResultsModal = lazyNamed(() => import('./modals/GoSpiderURLResultsModal'), 'GoSpiderURLResultsModal');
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
const AuthFlowModal = lazy(() => import('./modals/AuthFlowModal'));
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
const WelcomeModal = lazy(() => import('./modals/WelcomeModal.js'));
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
  untested: { border: '#6c757d', badge: 'secondary', label: 'Untested', className: '' },
  validated: { border: '#20c997', badge: 'success', label: 'Validated', className: 'threat-validated' },
  rejected: { border: '#dc3545', badge: 'danger', label: 'Rejected', className: '' },
  not_enough_info: { border: '#ffc107', badge: 'warning', text: 'dark', label: 'Not Enough Info', className: '' },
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
  critical:      { label: 'Critical',      bg: '#7f1d1d', fg: '#fecaca' },
  high:          { label: 'High',          bg: '#9a3412', fg: '#fed7aa' },
  moderate:      { label: 'Moderate',      bg: '#854d0e', fg: '#fde68a' },
  low:           { label: 'Low',           bg: '#1e3a5f', fg: '#bfdbfe' },
  informational: { label: 'Informational', bg: '#334155', fg: '#cbd5e1' },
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

const LaunchPadModal = lazy(() => import('./modals/LaunchPadModal.js'));
const ConfigUploadModal = lazy(() => import('./modals/ConfigUploadModal.js'));
const APIIntegrationModal = lazy(() => import('./modals/APIIntegrationModal.js'));
const GoogleDorkingModal = lazy(() => import('./modals/GoogleDorkingModal.js'));
const MetaDataModal = lazy(() => import('./modals/MetaDataModal.js'));
const ConfigureMetaDataModal = lazy(() => import('./modals/ConfigureMetaDataModal.js'));
const ROIReport = lazy(() => import('./components/ROIReport'));
const HelpMeLearnLazy = lazy(() => import('./components/HelpMeLearn'));
// Lazy because it ships its own markdown renderer and nobody opens the reader on page load. Nothing
// of it, code or content, is paid for until the book icon is clicked.
const KnowledgeBaseModal = lazy(() => import('./components/KnowledgeBaseModal.js'));

const HelpMeLearn = ({ section }) => (
  <Suspense fallback={<div style={{ height: '24px' }} />}>
    <HelpMeLearnLazy section={section} />
  </Suspense>
);

// Kept for the scan-history views, which are genuinely about one run. The tool CARDS no longer use
// it: see toolEndpointCounts. Parsing a per-run number and labelling it "Endpoints" is what made a
// Katana card read 1 straight after a run that found 775, because the run after it was a one-host
// probe and the card only ever showed the latest.
//
// Every URL-discovery tool writes the same summary sentence, so the count is parsed in one place
// rather than five copies of the same regex.
function countURLToolEndpoints(scan) {
  if (!scan || !scan.result) return 0;
  // TWO summary shapes are in play and this has to read both. The live-target crawlers write
  // "Found N direct endpoints and M adjacent endpoints with parameters". The archive tools query
  // several hosts per run and write "Found N direct and M adjacent endpoints across H of T hosts"
  // so the host count has somewhere to live. Matching only the first shape reported 0 on both
  // archive cards while their scans were finding hundreds of endpoints, which reads as a broken
  // tool rather than a parser that stopped matching.
  const match = String(scan.result).match(/Found (\d+) direct(?: endpoints)? and (\d+) adjacent endpoints/);
  return match ? parseInt(match[1], 10) + parseInt(match[2], 10) : 0;
}

// One card for every tool in both URL-discovery rows. `onConfig` is optional: the archive tools
// have nothing to configure because they never talk to the target.
const URLToolCard = ({ tool }) => (
  <Col className="mb-3">
    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '250px' }}>
      <Card.Body className="d-flex flex-column">
        <Card.Title className="text-danger mb-3">
          <a href={tool.link} className="text-danger text-decoration-none"
             target="_blank" rel="noopener noreferrer">
            {tool.name}
          </a>
        </Card.Title>
        <Card.Text className="text-white small fst-italic">
          {tool.description}
        </Card.Text>
        {/* Everything below the description is pinned to the bottom of the card, so the metric sits
            the SAME distance above the buttons on every card regardless of how long the description
            is. Metrics outside this block drift with the text above them. */}
        <div className="mt-auto">
          {/* An optional second metric, rendered to the LEFT of the result count. Tools that do not
              set one keep the single centred metric they had, so this cannot shift the cards that
              were not asked to change. Row/Col with card-metric-label is the same shape the
              multi-metric cards elsewhere use, so the label wrapping rules apply here too. */}
          {tool.secondaryLabel ? (
            <Row className="text-center align-items-start mb-3">
              <Col className="card-metric">
                <div className="text-danger fw-bold fs-4">{tool.secondaryCount}</div>
                <div className="text-muted small card-metric-label">{tool.secondaryLabel}</div>
              </Col>
              <Col className="card-metric">
                <div className="text-danger fw-bold fs-4">{tool.resultCount || 0}</div>
                <div className="text-muted small card-metric-label">{tool.resultLabel}</div>
              </Col>
            </Row>
          ) : (
            <div className="card-metric mb-3">
              <div className="text-danger fw-bold fs-4">{tool.resultCount || 0}</div>
              <div className="text-muted small card-metric-label">{tool.resultLabel}</div>
            </div>
          )}
          <div className="d-flex justify-content-center gap-2">
            {tool.onConfig && (
              <Button variant="outline-danger" className="flex-fill" onClick={tool.onConfig}
                      disabled={!tool.isActive || tool.isScanning}>
                Config
              </Button>
            )}
            <Button variant="outline-danger" className="flex-fill" onClick={tool.onScan}
                    disabled={!tool.isActive || tool.isScanning}>
              <div className="btn-content">
                {tool.isScanning ? <Spinner animation="border" size="sm" /> : 'Scan'}
              </div>
            </Button>
            <Button variant="outline-danger" className="flex-fill" onClick={tool.onResults}
                    disabled={!(tool.resultCount > 0) && (!tool.status || tool.status !== 'success')}>
              Results
            </Button>
          </div>
        </div>
      </Card.Body>
    </Card>
  </Col>
);

// One number in the Request Flow Replay card's metrics row.
//
// It exists because of the one thing a card cannot do by hand: TELL A ZERO FROM A FAILED COUNT. Both
// render as a single grey glyph and the operator reads the first one, so "no flows detected" and
// "the flow count could not be read" become the same statement on screen. The server never sends a
// value it could not compute - a failed metric arrives with no value at all - and this renders that
// absence as `n/a` in warning colour with the reason in the tooltip, which is a different thing to
// look at than a grey 0.
//
// Everything else is the shape the Consolidate Attack Vectors card uses: fw-bold fs-4 over a
// text-muted small card-metric-label, greyed to text-secondary at zero because a zero here is the
// reason a button below will do nothing.
const FlowCardMetric = ({ metric, label, sub, sub2, title }) => {
  const value = metric && metric.available ? metric.value : null;
  const missing = value === null || value === undefined;
  const tip = missing
    ? (metric && metric.error
      ? `This number could not be read: ${metric.error}`
      : 'This number has not been read yet.')
    : [title, metric.note].filter(Boolean).join(' ') || undefined;
  return (
    <Col title={tip}>
      <div className={`fw-bold fs-4 ${missing ? 'text-warning' : (value > 0 ? 'text-danger' : 'text-secondary')}`}>
        {missing ? 'n/a' : value.toLocaleString()}
      </div>
      <div className="text-muted small card-metric-label">{label}</div>
      {/* The second line carries the denominator or the split. Same treatment the WAF probe card's
          "will break scans" note uses, so it cannot change the card's height enough to move the
          buttons out of line with the cards beside it. */}
      {!missing && sub && (
        <div className="text-muted" style={{ fontSize: '0.68rem' }}>{sub}</div>
      )}
      {/* Third line, and only when there IS a difference to explain. Present on every card it would
          be noise; present when the headline is a fortieth of the total it is the answer to the
          question the operator is about to ask. */}
      {!missing && sub2 && (
        <div className="text-muted" style={{ fontSize: '0.62rem' }}>{sub2}</div>
      )}
    </Col>
  );
};

function App() {
  const [showScanHistoryModal, setShowScanHistoryModal] = useState(false);
  const [showRawResultsModal, setShowRawResultsModal] = useState(false);
  const [showDNSRecordsModal, setShowDNSRecordsModal] = useState(false);
  const [scanHistory, setScanHistory] = useState([]);
  const [rawResults, setRawResults] = useState([]);
  const [dnsRecords, setDnsRecords] = useState([]);
  const [showModal, setShowModal] = useState(false);
  const [showActiveModal, setShowActiveModal] = useState(false);
  const [showExportModal, setShowExportModal] = useState(false);
  const [showImportModal, setShowImportModal] = useState(false);
  const [showWelcomeModal, setShowWelcomeModal] = useState(false);
  const [showLaunchPadModal, setShowLaunchPadModal] = useState(false);
  const [showConfigUploadModal, setShowConfigUploadModal] = useState(false);
  const [showAPIIntegrationModal, setShowAPIIntegrationModal] = useState(false);
  const [selections, setSelections] = useState({
    type: '',
    inputText: '',
  });
  const [scopeTargets, setScopeTargets] = useState([]);
  const [activeTarget, setActiveTarget] = useState(null);
  const [amassScans, setAmassScans] = useState([]);
  const [errorMessage, setErrorMessage] = useState('');
  const [fadeIn, setFadeIn] = useState(false);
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
  const [showSubdomainsModal, setShowSubdomainsModal] = useState(false);
  const [cloudDomains, setCloudDomains] = useState([]);
  const [showCloudDomainsModal, setShowCloudDomainsModal] = useState(false);
  const [showToast, setShowToast] = useState(false);
  const [toastMessage, setToastMessage] = useState('');
  const [toastTitle, setToastTitle] = useState('Success');
  // Success or warning. The toast was success-only, so anything that went wrong had nowhere to go but
  // a blocking alert() the operator had to dismiss before they could carry on.
  const [toastVariant, setToastVariant] = useState('success');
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
  const [showCTLApiErrorModal, setShowCTLApiErrorModal] = useState(false);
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
  const [showScreenshotResultsModal, setShowScreenshotResultsModal] = useState(false);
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
  const [showToolsModal, setShowToolsModal] = useState(false);
  const [toolsModalInitialUrls, setToolsModalInitialUrls] = useState('');
  const [toolsModalInitialTab, setToolsModalInitialTab] = useState('url-populator');
  const [isAutoScanning, setIsAutoScanning] = useState(false);
  const [autoScanCurrentStep, setAutoScanCurrentStep] = useState(AUTO_SCAN_STEPS.IDLE);
  const [autoScanTargetId, setAutoScanTargetId] = useState(null);
  const [autoScanSessionId, setAutoScanSessionId] = useState(null);

  // Auto-scan progress comes from the server, not from an in-page loop.
  //
  // This is what makes a refresh a non-event: on mount, and every few seconds after, the current
  // step is read from auto_scan_state. A scan started in another tab, or before this page was
  // reloaded, is adopted here rather than being invisible. Modelled on the fuzz-run poller for the
  // same reason it was written that way -- the endpoint-scan poller only ever starts from a click,
  // so its running flag is lost on refresh, which is exactly the bug being fixed.
  useEffect(() => {
    if (!activeTarget || activeTarget.type !== 'Wildcard') return undefined;
    let cancelled = false;

    const read = async () => {
      try {
        const res = await fetch(`/api/api/auto-scan-state/${activeTarget.id}`);
        if (!res.ok || cancelled) return;
        const state = await res.json();
        const step = state.current_step || AUTO_SCAN_STEPS.IDLE;
        setAutoScanCurrentStep(step);
        setAutoScanTargetId(activeTarget.id);
        // Running is derived, never remembered. A step that is neither idle nor completed means the
        // server is mid-sequence, whoever started it and whatever this tab has been through.
        const live = step !== AUTO_SCAN_STEPS.IDLE
          && step !== AUTO_SCAN_STEPS.COMPLETED
          && String(step).toLowerCase() !== 'idle'
          && String(step).toLowerCase() !== 'completed';
        setIsAutoScanning(live && !state.is_paused);

        // Pause and cancel are server facts too, not just things this tab did. Deriving them here
        // is what makes the controls correct after a refresh: previously both were React booleans,
        // so a reloaded page showed a paused scan as running and offered Pause on a scan that was
        // already stopping.
        setIsAutoScanPaused(!!state.is_paused);
        setIsAutoScanPausing(false);
        // "Cancelling" is the window between the flag being set and the sequence noticing: the
        // request is in, the current tool is still finishing. Once the run reaches a terminal step
        // there is nothing left to cancel.
        setIsAutoScanCancelling(!!state.is_cancelled && live);
      } catch (err) {
        // A failed poll is not a finished scan. Leaving the last known state alone is the honest
        // reading; clearing it would make a network blip look like the run had ended.
      }
    };

    read();
    const timer = setInterval(read, 3000);
    return () => { cancelled = true; clearInterval(timer); };
  }, [activeTarget]);
  const [showAutoScanHistoryModal, setShowAutoScanHistoryModal] = useState(false);
  const [autoScanSessions, setAutoScanSessions] = useState([]);
  // Add these state variables near the other auto scan related states
  const [isAutoScanPaused, setIsAutoScanPaused] = useState(false);
  const [isAutoScanPausing, setIsAutoScanPausing] = useState(false);
  const [isAutoScanCancelling, setIsAutoScanCancelling] = useState(false);

  const [showGlobalScansModal, setShowGlobalScansModal] = useState(false);
  const [showNotesModal, setShowNotesModal] = useState(false);
  const [showKnowledgeBaseModal, setShowKnowledgeBaseModal] = useState(false);
  const [isWildfireRunning, setIsWildfireRunning] = useState(false);
  const [, setWildfireCancelled] = useState(false);
  const [wildfireProgress, setWildfireProgress] = useState(null);
  const wildfireCancelledRef = useRef(false);

  // Slowburn state
  const [isSlowburnRunning, setIsSlowburnRunning] = useState(false);
  const [slowburnProgress, setSlowburnProgress] = useState(null);
  const slowburnCancelledRef = useRef(false);
  const activeTargetRef = useRef(null);
  const httpxScanConfigRef = useRef(null);
  activeTargetRef.current = activeTarget;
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
  const [showGoogleDorkingHistoryModal, setShowGoogleDorkingHistoryModal] = useState(false);
  const [showGoogleDorkingManualModal, setShowGoogleDorkingManualModal] = useState(false);
  const [googleDorkingDomains, setGoogleDorkingDomains] = useState([]);
  const [googleDorkingError, setGoogleDorkingError] = useState('');
  const [showAPIKeysConfigModal, setShowAPIKeysConfigModal] = useState(false);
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
  const [showTrimRootDomainsModal, setShowTrimRootDomainsModal] = useState(false);
  const [showTrimNetworkRangesModal, setShowTrimNetworkRangesModal] = useState(false);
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
  const [showAmassIntelConfigModal, setShowAmassIntelConfigModal] = useState(false);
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
    if (showConfigureMetaDataModal && configureMetaDataQuery.data) {
      setTargetURLs(configureMetaDataQuery.data);
    }
  }, [showConfigureMetaDataModal, configureMetaDataQuery.data]);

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
  
  const [showKatanaURLResultsModal, setShowKatanaURLResultsModal] = useState(false);
  const [showLinkFinderURLResultsModal, setShowLinkFinderURLResultsModal] = useState(false);
  const [showWaybackURLsResultsModal, setShowWaybackURLsResultsModal] = useState(false);
  const [showGAUURLResultsModal, setShowGAUURLResultsModal] = useState(false);
  const [showGoSpiderURLResultsModal, setShowGoSpiderURLResultsModal] = useState(false);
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
  // it advance.
  const [scanClockTick, setScanClockTick] = useState(0);
  const amassScanRunning = isScanning || mostRecentAmassScanStatus === 'pending';
  useEffect(() => {
    if (!amassScanRunning) return undefined;
    const t = setInterval(() => setScanClockTick((n) => n + 1), 1000);
    return () => clearInterval(t);
  }, [amassScanRunning]);

  const amassElapsed = useMemo(() => {
    if (!amassScanRunning) return null;
    const startedAt = mostRecentAmassScan?.created_at;
    if (!startedAt) return null;
    const secs = Math.max(0, Math.floor((Date.now() - new Date(startedAt).getTime()) / 1000));
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = secs % 60;
    return h > 0
      ? `${h}h ${String(m).padStart(2, '0')}m`
      : `${m}m ${String(s).padStart(2, '0')}s`;
    // scanClockTick is the whole point of the dependency: it is what re-renders the clock.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [amassScanRunning, mostRecentAmassScan, scanClockTick]);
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
  const [showAuthFlowModal, setShowAuthFlowModal] = useState(false);
  const [authFlowCategory, setAuthFlowCategory] = useState('login');
  const [showClientIdentityModal, setShowClientIdentityModal] = useState(false);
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

  const handleCloseSubdomainsModal = () => setShowSubdomainsModal(false);
  const handleCloseCloudDomainsModal = () => setShowCloudDomainsModal(false);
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
  
  const handleCloseToolsModal = () => {
    setShowToolsModal(false);
    setToolsModalInitialUrls('');
    setToolsModalInitialTab('url-populator');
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

  const handleCloseTrimRootDomainsModal = () => setShowTrimRootDomainsModal(false);
  const handleOpenTrimRootDomainsModal = () => setShowTrimRootDomainsModal(true);

  const handleCloseTrimNetworkRangesModal = () => setShowTrimNetworkRangesModal(false);
  const handleOpenTrimNetworkRangesModal = () => setShowTrimNetworkRangesModal(true);

  const handleCloseLiveWebServersResultsModal = () => setShowLiveWebServersResultsModal(false);
  const handleOpenLiveWebServersResultsModal = () => setShowLiveWebServersResultsModal(true);

  const handleCloseAmassEnumConfigModal = () => setShowAmassEnumConfigModal(false);
  const handleOpenAmassEnumConfigModal = () => setShowAmassEnumConfigModal(true);

  const handleCloseAmassEnumCompanyResultsModal = () => setShowAmassEnumCompanyResultsModal(false);
  const handleOpenAmassEnumCompanyResultsModal = () => setShowAmassEnumCompanyResultsModal(true);
  
  const handleCloseAmassEnumCompanyHistoryModal = () => setShowAmassEnumCompanyHistoryModal(false);
  const handleOpenAmassEnumCompanyHistoryModal = () => setShowAmassEnumCompanyHistoryModal(true);

  const handleAmassEnumConfigSave = async (config) => {
    if (config && config.domains) {
      setAmassEnumSelectedDomainsCount(config.domains.length);
    }
    // Reload the complete config to recalculate wildcard domains count
    await loadAmassEnumConfig();
  };

  const loadAmassEnumConfig = async () => {
    if (!activeTarget?.id) return;

    try {
      const response = await fetch(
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
            const scopeTargetsResponse = await fetch(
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
                    const liveWebServersResponse = await fetch(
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
          const rawResultsResponse = await fetch(
            `/api/amass-enum-company/${mostRecentAmassEnumCompanyScan.scan_id}/raw-results`
          );
          if (rawResultsResponse.ok) {
            const rawResults = await rawResultsResponse.json();
            // Count unique domains from raw results, not total number of results
            const uniqueDomains = rawResults ? [...new Set(rawResults.map(result => result.domain))].length : 0;
            setAmassEnumScannedDomainsCount(uniqueDomains);
          }

          // Fetch cloud domains count
          const cloudDomainsResponse = await fetch(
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
          const dnsRecordsResponse = await fetch(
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

  const handleCloseAmassIntelConfigModal = () => setShowAmassIntelConfigModal(false);
  const handleOpenAmassIntelConfigModal = () => setShowAmassIntelConfigModal(true);

  const handleAmassIntelConfigSave = (config) => {
    if (config && config.network_ranges) {
      setAmassIntelSelectedNetworkRangesCount(config.network_ranges.length);
    }
  };

  const loadAmassIntelConfig = async () => {
    if (!activeTarget?.id) return;

    try {
      const response = await fetch(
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
        monitorIPPortScanStatus(
          response.scan_id,
          (statusData) => {
            setMostRecentIPPortScanStatus(statusData);
            console.log('IP/Port scan status update:', statusData);
          },
          (completedData) => {
            console.log('IP/Port scan completed:', completedData);
            setMostRecentIPPortScan(completedData);
            setIsIPPortScanning(false);
            // Refresh IP/Port scans list
            fetchIPPortScans(activeTarget, setIPPortScans, setMostRecentIPPortScan, setMostRecentIPPortScanStatus);
          },
          (error) => {
            console.error('IP/Port scan error:', error);
            setIsIPPortScanning(false);
          }
        );
      }
    } catch (error) {
      console.error('Error initiating IP/Port scan:', error);
      setIsIPPortScanning(false);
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
      }
    } catch (error) {
      console.error('Error initiating Company metadata scan:', error);
      setIsCompanyMetaDataScanning(false);
    }
  };

  const handleLiveWebServersResults = () => {
    setShowLiveWebServersResultsModal(true);
  };

  const handleInvestigateRootDomains = () => {
    initiateInvestigateScan(
      activeTarget,
      monitorInvestigateScanStatus,
      setIsInvestigateScanning,
      setInvestigateScans,
      setMostRecentInvestigateScanStatus,
      setMostRecentInvestigateScan
    );
  };

  const handleValidateRootDomains = () => {
    console.log('Validate Root Domains clicked');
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
    fetchScopeTargets();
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
      fetchIPPortScans(activeTarget, setIPPortScans, setMostRecentIPPortScan, setMostRecentIPPortScanStatus);
      fetchNucleiScans(activeTarget, setNucleiScans, setMostRecentNucleiScan, setMostRecentNucleiScanStatus, setActiveNucleiScan);
      if (activeTarget.type === 'Wildcard') {
        fetchNucleiScans(activeTarget, setWildcardNucleiScans, setMostRecentWildcardNucleiScan, setMostRecentWildcardNucleiScanStatus, setActiveWildcardNucleiScan);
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
          const response = await fetch(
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

  const handleOpenRawResultsModal = () => {
    if (amassScans.length > 0) {
      const mostRecentScan = amassScans.reduce((latest, scan) => {
        const scanDate = new Date(scan.created_at);
        return scanDate > new Date(latest.created_at) ? scan : latest;
      }, amassScans[0]);

      const rawResults = mostRecentScan.result ? mostRecentScan.result.split('\n') : [];
      setRawResults(rawResults);
      setShowRawResultsModal(true);
    } else {
      setShowRawResultsModal(true);
      console.warn("No scans available for raw results");
    }
  };

  const handleOpenSubdomainsModal = async () => {
    if (amassScans.length > 0) {
      const mostRecentScan = amassScans.reduce((latest, scan) => {
        const scanDate = new Date(scan.created_at);
        return scanDate > new Date(latest.created_at) ? scan : latest;
      }, amassScans[0]);

      try {
        const response = await fetch(
          `/api/amass/${mostRecentScan.scan_id}/subdomain`
        );
        if (!response.ok) {
          throw new Error('Failed to fetch subdomains');
        }
        const subdomainsData = await response.json();
        setSubdomains(subdomainsData);
        setShowSubdomainsModal(true);
      } catch (error) {
        setShowSubdomainsModal(true);
        console.error("Error fetching subdomains:", error);
      }
    } else {
      setShowSubdomainsModal(true);
      console.warn("No scans available for subdomains");
    }
  };

  const handleOpenCloudDomainsModal = async () => {
    if (amassScans.length > 0) {
      const mostRecentScan = amassScans.reduce((latest, scan) => {
        const scanDate = new Date(scan.created_at);
        return scanDate > new Date(latest.created_at) ? scan : latest;
      }, amassScans[0]);

      try {
        const response = await fetch(
          `/api/amass/${mostRecentScan.scan_id}/cloud`
        );
        if (!response.ok) {
          throw new Error('Failed to fetch cloud domains');
        }
        const cloudData = await response.json();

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
        setShowCloudDomainsModal(true);
      } catch (error) {
        setCloudDomains([]);
        setShowCloudDomainsModal(true);
        console.error("Error fetching cloud domains:", error);
      }
    } else {
      setCloudDomains([]);
      setShowCloudDomainsModal(true);
      console.warn("No scans available for cloud domains");
    }
  };

  const handleOpenDNSRecordsModal = async () => {
    if (amassScans.length > 0) {
      const mostRecentScan = amassScans.reduce((latest, scan) => {
        const scanDate = new Date(scan.created_at);
        return scanDate > new Date(latest.created_at) ? scan : latest;
      }, amassScans[0]);

      try {
        const response = await fetch(
          `/api/amass/${mostRecentScan.scan_id}/dns`
        );
        if (!response.ok) {
          throw new Error('Failed to fetch DNS records');
        }
        const dnsData = await response.json();
        if (dnsData !== null) {
          setDnsRecords(dnsData);
        } else {
          setDnsRecords([]);
        }
        setShowDNSRecordsModal(true);
      } catch (error) {
        setShowDNSRecordsModal(true);
        console.error("Error fetching DNS records:", error);
      }
    } else {
      setShowDNSRecordsModal(true);
      console.warn("No scans available for DNS records");
    }
  };

  const handleClose = () => {
    setShowModal(false);
    setErrorMessage('');
  };

  const handleActiveModalClose = () => {
    setShowActiveModal(false);
  };

  const handleActiveModalOpen = () => {
    setShowActiveModal(true);
  };

  const handleOpen = () => {
    setSelections({ type: '', inputText: '' });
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
          }),
        });

        if (!response.ok) {
          throw new Error('Network response was not ok');
        }

        await fetchScopeTargets();
        handleClose();
        setSelections({
          type: '',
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
    if (!idToDelete) return;

    try {
      const response = await fetch(`/api/scopetarget/delete/${idToDelete}`, {
        method: 'DELETE',
      });

      if (!response.ok) {
        throw new Error('Failed to delete scope target');
      }

      setScopeTargets((prev) => {
        const updatedTargets = prev.filter((target) => target.id !== idToDelete);
        
        if (activeTarget?.id === idToDelete) {
          const newActiveTarget = updatedTargets.length > 0 ? updatedTargets[0] : null;
          setActiveTarget(newActiveTarget);
          if (!newActiveTarget && showActiveModal) {
            setShowActiveModal(false);
            setShowModal(true);
          }
        }
        
        return updatedTargets;
      });
    } catch (error) {
      console.error('Error deleting scope target:', error);
    }
  };

  const fetchScopeTargets = async () => {
    try {
      const response = await fetch(
        `/api/scopetarget/read`
      );
      if (!response.ok) {
        throw new Error('Failed to fetch scope targets');
      }
      const data = await response.json();
      setScopeTargets(data || []);
      setFadeIn(true);
      
      const bblpDismissed = localStorage.getItem('bblp_modal_dismissed');
      if (!bblpDismissed) {
        setShowLaunchPadModal(true);
      }

      if (data && data.length > 0) {
        const activeTargets = data.filter(target => target.active);
        
        if (activeTargets.length === 1) {
          setActiveTarget(activeTargets[0]);
        } else {
          setActiveTarget(data[0]);
          try {
            await fetch(
              `/api/scopetarget/${data[0].id}/activate`,
              {
                method: 'POST',
              }
            );
          } catch (error) {
            console.error('Error setting active scope target:', error);
          }
        }
      } else if (bblpDismissed) {
        setShowWelcomeModal(true);
      }
    } catch (error) {
      console.error('Error fetching scope targets:', error);
      setScopeTargets([]);
    }
  };

  const handleActiveSelect = async (target) => {
    // Reset all scan-related states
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
    setRawResults([]);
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
    
    // Reset company scan states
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
    
    setActiveTarget(target);
    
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
      // Update the local scope targets list to reflect the change
      setScopeTargets(prev => prev.map(t => ({
        ...t,
        active: t.id === target.id
      })));

      // Fetch new scan data for the new active target
      if (target.id) {
        // Fetch screenshot scans
        const screenshotResponse = await fetch(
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
        const metadataResponse = await fetch(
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
        const cewlResponse = await fetch(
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
        const shufflednsResponse = await fetch(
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
        const shufflednsCustomResponse = await fetch(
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
        const securitytrailsResponse = await fetch(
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
        const censysResponse = await fetch(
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
        const shodanResponse = await fetch(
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
        const githubResponse = await fetch(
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
      console.error('Error updating active scope target:', error);
    }
  };

  const handleSelect = (key, value) => {
    setSelections((prev) => ({ ...prev, [key]: value }));
    setErrorMessage('');
  };

  const handleCloseScanHistoryModal = () => setShowScanHistoryModal(false);
  const handleCloseRawResultsModal = () => setShowRawResultsModal(false);
  const handleCloseDNSRecordsModal = () => setShowDNSRecordsModal(false);


  const startAmassScan = () => {
    initiateAmassScan(activeTarget, monitorScanStatus, setIsScanning, setAmassScans, setMostRecentAmassScanStatus, setDnsRecords, setSubdomains, setCloudDomains, setMostRecentAmassScan)
  }

  const startAmassIntelScan = () => {
    initiateAmassIntelScan(activeTarget, monitorAmassIntelScanStatus, setIsAmassIntelScanning, setAmassIntelScans, setMostRecentAmassIntelScanStatus, setMostRecentAmassIntelScan, setAmassIntelNetworkRanges)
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
    setShowGlobalScansModal(true);

    setWildfireProgress({
      targets,
      totalTargets: targets.length,
      currentIndex: 0,
      currentTarget: targets[0]
    });

    for (let i = 0; i < targets.length; i++) {
      if (wildfireCancelledRef.current) {
        console.log('[Wildfire] Cancelled by user.');
        break;
      }

      const target = targets[i];
      console.log(`[Wildfire] Starting target ${i + 1}/${targets.length}: ${target.scope_target}`);

      setWildfireProgress({
        targets,
        totalTargets: targets.length,
        currentIndex: i,
        currentTarget: target
      });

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
    setShowGlobalScansModal(true);

    setSlowburnProgress({
      programsScanned: 0,
      targetsScanned: 0,
      currentProgram: null,
      currentTarget: null,
      scannedTargets: [],
      lastCompletedTarget: null,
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
    initiateHttpxScan(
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
    initiateGauScan(
      activeTarget,
      monitorGauScanStatus,
      setIsGauScanning,
      setGauScans,
      setMostRecentGauScanStatus,
      setMostRecentGauScan
    );
  };

  const startSublist3rScan = () => {
    initiateSublist3rScan(
      activeTarget,
      monitorSublist3rScanStatus,
      setIsSublist3rScanning,
      setSublist3rScans,
      setMostRecentSublist3rScanStatus,
      setMostRecentSublist3rScan
    );
  };

  const startAssetfinderScan = () => {
    initiateAssetfinderScan(
      activeTarget,
      monitorAssetfinderScanStatus,
      setIsAssetfinderScanning,
      setAssetfinderScans,
      setMostRecentAssetfinderScanStatus,
      setMostRecentAssetfinderScan
    );
  };

  const startCTLScan = () => {
    initiateCTLScan(
      activeTarget,
      monitorCTLScanStatus,
      setIsCTLScanning,
      setCTLScans,
      setMostRecentCTLScanStatus,
      setMostRecentCTLScan
    );
  };

  const startCTLCompanyScan = () => {
    initiateCTLCompanyScan(
      activeTarget,
      monitorCTLCompanyScanStatus,
      setIsCTLCompanyScanning,
      setCTLCompanyScans,
      setMostRecentCTLCompanyScanStatus,
      setMostRecentCTLCompanyScan
    );
  };

  const startCloudEnumScan = () => {
    initiateCloudEnumScan(
      activeTarget,
      monitorCloudEnumScanStatus,
      setIsCloudEnumScanning,
      setCloudEnumScans,
      setMostRecentCloudEnumScanStatus,
      setMostRecentCloudEnumScan
    );
  };

  const startMetabigorCompanyScan = () => {
    initiateMetabigorCompanyScan(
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
    initiateSubfinderScan(
      activeTarget,
      monitorSubfinderScanStatus,
      setIsSubfinderScanning,
      setSubfinderScans,
      setMostRecentSubfinderScanStatus,
      setMostRecentSubfinderScan
    );
  };

  const startShuffleDNSScan = () => {
    initiateShuffleDNSScan(
      activeTarget,
      monitorShuffleDNSScanStatus,
      setIsShuffleDNSScanning,
      setShuffleDNSScans,
      setMostRecentShuffleDNSScanStatus,
      setMostRecentShuffleDNSScan
    );
  };

  const startCeWLScan = () => {
    initiateCeWLScan(
      activeTarget,
      monitorCeWLScanStatus, // poll the actual CeWL scan status so the spinner stops on completion
      setIsCeWLScanning,
      setCeWLScans,
      setMostRecentCeWLScanStatus,
      setMostRecentCeWLScan
    );
  };

  const startGoSpiderScan = () => {
    initiateGoSpiderScan(
      activeTarget,
      monitorGoSpiderScanStatus,
      setIsGoSpiderScanning,
      setGoSpiderScans,
      setMostRecentGoSpiderScanStatus,
      setMostRecentGoSpiderScan
    );
  };

  const startSubdomainizerScan = () => {
    initiateSubdomainizerScan(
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
          <MdCopyAll size={14} />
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
    // Configuration is already saved in the modal, just close it
    setShowCloudEnumConfigModal(false);
  };

  const handleCloseNucleiConfigModal = () => setShowNucleiConfigModal(false);
  const handleOpenNucleiConfigModal = () => setShowNucleiConfigModal(true);

  const loadNucleiConfig = async () => {
    if (!activeTarget?.id) return;


    try {
      const response = await fetch(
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
              const targetsResp = await fetch(`/api/scopetarget/${activeTarget.id}/wildcard-nuclei-targets`);
              if (targetsResp.ok) {
                const data = await targetsResp.json();
                autoTargets = (data.targets || []).filter(Boolean);
              }
            } else {
              const assetsResp = await fetch(`/api/attack-surface-assets/${activeTarget.id}`);
              if (assetsResp.ok) {
                const data = await assetsResp.json();
                if (data.assets && Array.isArray(data.assets)) {
                  autoTargets = data.assets.map(a => a.id).filter(Boolean);
                }
              }
            }

            if (autoTargets.length > 0) {
              config.targets = autoTargets;
              config.target_mode = activeTarget.type === 'Wildcard' ? 'httpx_targets' : 'attack_surface';

              await fetch(`/api/nuclei-config/${activeTarget.id}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(config),
              });
            }
          } catch (targetErr) {
            console.error('Error auto-populating Nuclei targets:', targetErr);
          }
        }

        setNucleiConfig(config);
      }
    } catch (error) {
      console.error('Error loading Nuclei config:', error);
    }
  };

  const handleNucleiConfigSave = async (config) => {
    console.log('Nuclei configuration saved:', config);
    setNucleiConfig(config);
    setShowNucleiConfigModal(false);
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


    try {
      const response = await fetch(`/api/nuclei-config/${activeTarget.id}`);
      if (response.ok) {
        const config = await response.json();
        let needsSave = false;

        if (!config.templates || config.templates.length === 0) {
          config.templates = DEFAULT_NUCLEI_TEMPLATES;
          needsSave = true;
        }
        if (!config.severities || config.severities.length === 0) {
          config.severities = DEFAULT_NUCLEI_SEVERITIES;
          needsSave = true;
        }

        if (!config.targets || config.targets.length === 0) {
          try {
            const targetsResponse = await fetch(`/api/scopetarget/${activeTarget.id}/wildcard-nuclei-targets`);
            if (targetsResponse.ok) {
              const targetsData = await targetsResponse.json();
              const httpxTargets = (targetsData.targets || []).filter(Boolean);
              if (httpxTargets.length > 0) {
                config.targets = httpxTargets;
                config.target_mode = 'httpx_targets';
                needsSave = true;
              }
            }
          } catch (targetErr) {
            console.error('Error auto-populating Nuclei targets:', targetErr);
          }
        }

        if (needsSave && config.targets && config.targets.length > 0) {
          await fetch(`/api/nuclei-config/${activeTarget.id}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(config),
          });
        }

        setWildcardNucleiConfig(config);
      }
    } catch (error) {
      console.error('Error loading Wildcard Nuclei config:', error);
    }
  };

  const handleWildcardNucleiConfigSave = async (config) => {
    setWildcardNucleiConfig(config);
    setShowWildcardNucleiConfigModal(false);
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

  const startWildcardNucleiScan = () => {
    initiateNucleiScan(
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
      const response = await fetch(
        `/api/katana-company-config/${activeTarget.id}`
      );
      
      if (!response.ok) {
        console.error('No Katana Company configuration found');
        setToastTitle('Configuration Required');
        setToastMessage('Please configure domains in the Katana Company configuration before starting the scan.');
        setShowToast(true);
        setTimeout(() => setShowToast(false), 5000);
        return;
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
      return;
    }

    await initiateKatanaCompanyScan(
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
    }
  };

  const handleCloseMetabigorCompanyResultsModal = () => setShowMetabigorCompanyResultsModal(false);
  const handleOpenMetabigorCompanyResultsModal = () => setShowMetabigorCompanyResultsModal(true);
  
  const handleCloseMetabigorCompanyHistoryModal = () => setShowMetabigorCompanyHistoryModal(false);
  const handleOpenMetabigorCompanyHistoryModal = () => setShowMetabigorCompanyHistoryModal(true);

  const handleCloseGoogleDorkingResultsModal = () => setShowGoogleDorkingResultsModal(false);
  const handleOpenGoogleDorkingResultsModal = () => setShowGoogleDorkingResultsModal(true);
  
  const handleCloseGoogleDorkingHistoryModal = () => setShowGoogleDorkingHistoryModal(false);
  const handleOpenGoogleDorkingHistoryModal = () => setShowGoogleDorkingHistoryModal(true);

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
      const response = await fetch(`/api/api/google-dorking-domains`, {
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
      const response = await fetch(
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

  const fetchNucleiScans = async (activeTarget, setNucleiScans, setMostRecentNucleiScan, setMostRecentNucleiScanStatus, setActiveNucleiScan) => {
    if (!activeTarget) return;

    try {
      console.log('[fetchNucleiScans] Fetching nuclei scans for target:', activeTarget.id);
      const response = await fetch(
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
      const response = await fetch(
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
          const response = await fetch(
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
          const response = await fetch(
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
  const handleSaveHttpxConfig = async (config) => {
    setHttpxScanConfig(config);
    if (activeTarget?.id) {
      try {
        await fetch(`/api/httpx-config/${activeTarget.id}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(config),
        });
      } catch (err) {
        console.error('Error saving HTTPX config to server:', err);
      }
    }
  };

  const loadHttpxConfig = async () => {
    if (!activeTarget?.id) return;
    try {
      const response = await fetch(`/api/httpx-config/${activeTarget.id}`);
      if (response.ok) {
        const config = await response.json();
        if (config && Object.keys(config).length > 0) {
          setHttpxScanConfig(config);
        }
      }
    } catch (err) {
      console.error('Error loading HTTPX config:', err);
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

  const handleCloseScreenshotResultsModal = () => setShowScreenshotResultsModal(false);
  const handleOpenScreenshotResultsModal = () => setShowScreenshotResultsModal(true);

  const startNucleiScreenshotScan = () => {
    initiateNucleiScreenshotScan(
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
    initiateMetaDataScan(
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

  const [metaDataElapsedTime, setMetaDataElapsedTime] = useState('0m 00s');

  useEffect(() => {
    let intervalId;
    if ((mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' || mostRecentMetaDataScanStatus === 'cancelling') && 
        mostRecentMetaDataScan && mostRecentMetaDataScan.created_at) {
      intervalId = setInterval(() => {
        const elapsed = Math.floor((new Date() - new Date(mostRecentMetaDataScan.created_at)) / 1000);
        const minutes = Math.floor(elapsed / 60);
        const seconds = elapsed % 60;
        setMetaDataElapsedTime(`${minutes}m ${seconds.toString().padStart(2, '0')}s`);
      }, 1000);
    }
    return () => {
      if (intervalId) clearInterval(intervalId);
    };
  }, [mostRecentMetaDataScanStatus, mostRecentMetaDataScan]);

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

  const handleOpenSettingsModal = () => {
    setShowSettingsModal(true);
  };

  const handleOpenToolsModal = () => {
    setShowToolsModal(true);
  };

  const handleOpenToolsModalWithUrls = (urls) => {
    setToolsModalInitialUrls(urls);
    setToolsModalInitialTab('url-populator');
    setShowToolsModal(true);
  };

  const handleOpenExportModal = () => {
    setShowExportModal(true);
  };

  const handleOpenImportModal = () => {
    setShowImportModal(true);
  };

  const handleCloseImportModal = () => {
    setShowImportModal(false);
  };

  const handleCloseWelcomeModal = () => {
    setShowWelcomeModal(false);
  };

  const handleCloseLaunchPadModal = () => {
    setShowLaunchPadModal(false);
    if (scopeTargets.length === 0) {
      setShowWelcomeModal(true);
    }
  };

  const handleCloseConfigUploadModal = () => {
    setShowConfigUploadModal(false);
  };

  const handleCloseAPIIntegrationModal = () => {
    setShowAPIIntegrationModal(false);
  };

  const handleWelcomeAddScopeTarget = () => {
    setShowWelcomeModal(false);
    setShowModal(true);
  };

  const handleWelcomeImportData = () => {
    setShowWelcomeModal(false);
    setShowImportModal(true);
  };

  const handleWelcomeUploadConfig = () => {
    setShowWelcomeModal(false);
    setShowConfigUploadModal(true);
  };

  const handleWelcomeUseAPI = () => {
    setShowWelcomeModal(false);
    setShowAPIIntegrationModal(true);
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

  const handleBackToWelcome = () => {
    setShowModal(false);
    setShowImportModal(false);
    setShowConfigUploadModal(false);
    setShowAPIIntegrationModal(false);
    setShowWelcomeModal(true);
  };

  const handleOpenSettingsOnAPIKeysTab = () => {
    setShowAPIKeysConfigModal(false);
    setSettingsModalInitialTab('api-keys');
    setShowSettingsModal(true);
  };

  // Add scroll position restoration
  useEffect(() => {
    const handleBeforeUnload = () => {
      sessionStorage.setItem('scrollPosition', window.scrollY.toString());
    };

    const restoreScrollPosition = () => {
      const scrollPosition = sessionStorage.getItem('scrollPosition');
      if (scrollPosition) {
        window.scrollTo({
          top: parseInt(scrollPosition, 10),
          behavior: 'smooth'
        });
      }
    };

    window.addEventListener('beforeunload', handleBeforeUnload);
    restoreScrollPosition();

    return () => {
      window.removeEventListener('beforeunload', handleBeforeUnload);
    };
  }, []);

  const fetchAutoScanState = async (targetId) => {
    if (!targetId) return;
    
    try {
      const response = await fetch(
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
      const response = await fetch(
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

  // Add this useEffect to poll for auto scan state changes
  useEffect(() => {
    if (isAutoScanning && activeTarget && activeTarget.id) {
      const interval = setInterval(async () => {
        try {
          const response = await fetch(
            `/api/api/auto-scan-state/${activeTarget.id}`
          );
          
          if (response.ok) {
            const data = await response.json();
            
            // Update pause state
            if (data.is_paused && !isAutoScanPaused) {
              setIsAutoScanPaused(true);
              setIsAutoScanPausing(false);
            } else if (!data.is_paused && isAutoScanPaused) {
              setIsAutoScanPaused(false);
            }
            
            // Update cancel state - reset to false when the scan is no longer running
            // This will switch the button back to "Cancel" after successful cancellation
            if (data.is_cancelled && !isAutoScanCancelling) {
              setIsAutoScanCancelling(true);
            } else if (!isAutoScanning && isAutoScanCancelling) {
              setIsAutoScanCancelling(false);
            }
            
            // If scan completed, reset states
            if (data.current_step === AUTO_SCAN_STEPS.COMPLETED) {
              setIsAutoScanPaused(false);
              setIsAutoScanPausing(false);
              setIsAutoScanCancelling(false);
            }
          }
        } catch (error) {
          console.error('Error polling auto scan state:', error);
        }
      }, 2000);
      
      return () => clearInterval(interval);
    } else if (!isAutoScanning && isAutoScanCancelling) {
      // Reset the cancelling state when the scan is no longer running
      setIsAutoScanCancelling(false);
    }
  }, [isAutoScanning, activeTarget, isAutoScanPaused, isAutoScanPausing, isAutoScanCancelling]);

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
      const response = await fetch(`/api/api/reverse-whois-domains`, {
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
      const response = await fetch(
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
      const response = await fetch(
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
    initiateSecurityTrailsCompanyScan(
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
          const response = await fetch(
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
          const response = await fetch(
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
          const response = await fetch(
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
          const response = await fetch(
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
              
              // Fetch raw results to get actual scanned domains count
              if (mostRecentScan.scan_id) {
                const rawResultsResponse = await fetch(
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
                const cloudDomainsResponse = await fetch(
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
          const response = await fetch(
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
                const dnsRecordsResponse = await fetch(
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
          const response = await fetch(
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
                const assetsResponse = await fetch(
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

  const startNucleiScan = () => {
    initiateNucleiScan(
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
    initiateCensysCompanyScan(
      activeTarget,
      monitorCensysCompanyScanStatus,
      setIsCensysCompanyScanning,
      setCensysCompanyScans,
      setMostRecentCensysCompanyScanStatus,
      setMostRecentCensysCompanyScan
    );
  };

  const startShodanCompanyScan = () => {
    initiateShodanCompanyScan(
      activeTarget,
      monitorShodanCompanyScanStatus,
      setIsShodanCompanyScanning,
      setShodanCompanyScans,
      setMostRecentShodanCompanyScanStatus,
      setMostRecentShodanCompanyScan
    );
  };

  const startGitHubReconScan = () => {
    initiateGitHubReconScan(
      activeTarget,
      monitorGitHubReconScanStatus,
      setIsGitHubReconScanning,
      setGitHubReconScans,
      setMostRecentGitHubReconScanStatus,
      setMostRecentGitHubReconScan
    );
  };

  const startKatanaURLScan = () => {
    initiateKatanaURLScan(
      activeTarget,
      setIsKatanaURLScanning,
      setKatanaURLScans,
      setMostRecentKatanaURLScan,
      setMostRecentKatanaURLScanStatus
    );
  };

  const startLinkFinderURLScan = () => {
    initiateLinkFinderURLScan(
      activeTarget,
      setIsLinkFinderURLScanning,
      setLinkFinderURLScans,
      setMostRecentLinkFinderURLScan,
      setMostRecentLinkFinderURLScanStatus
    );
  };

  const startWaybackURLsScan = () => {
    initiateWaybackURLsScan(
      activeTarget,
      setIsWaybackURLsScanning,
      setWaybackURLsScans,
      setMostRecentWaybackURLsScan,
      setMostRecentWaybackURLsScanStatus
    );
  };

  const startGAUURLScan = () => {
    initiateGAUURLScan(
      activeTarget,
      setIsGAUURLScanning,
      setGAUURLScans,
      setMostRecentGAUURLScan,
      setMostRecentGAUURLScanStatus
    );
  };

  const startGoSpiderURLScan = () => {
    initiateGoSpiderURLScan(
      activeTarget,
      setIsGoSpiderURLScanning,
      setGoSpiderURLScans,
      setMostRecentGoSpiderURLScan,
      setMostRecentGoSpiderURLScanStatus
    );
  };

  const startFFUFURLScan = () => {
    initiateFFUFURLScan(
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
      const res = await fetch(`/api/waf-probe/config/${activeTarget.id}`);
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
    initiateWAFProbeScan(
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
      const res = await fetch(`/api/fuzz/${activeTarget.id}/findings?tool=ffuf&limit=1`);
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
      const res = await fetch(`/api/fuzz/${activeTarget.id}/latest-run`);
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
        const res = await fetch(`/api/param-enum/${activeTarget.id}/targets?tool=${tool}`);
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
      const res = await fetch(`/api/fuzz/${activeTarget.id}/run`, {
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
    const started = await go(false);
    if (!started) { setIsFFUFFlowRunning(false); return; }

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
    initiateArjunScan(
      activeTarget,
      setIsArjunScanning,
      setArjunScans,
      setMostRecentArjunScan,
      setMostRecentArjunScanStatus
    );
  };

  const startX8Scan = () => {
    initiateX8Scan(
      activeTarget,
      setIsX8Scanning,
      setX8Scans,
      setMostRecentX8Scan,
      setMostRecentX8ScanStatus
    );
  };

  const handleOpenKatanaURLResultsModal = () => setShowKatanaURLResultsModal(true);
  const handleCloseKatanaURLResultsModal = () => setShowKatanaURLResultsModal(false);
  const handleOpenLinkFinderURLResultsModal = () => setShowLinkFinderURLResultsModal(true);
  const handleCloseLinkFinderURLResultsModal = () => setShowLinkFinderURLResultsModal(false);
  const handleOpenWaybackURLsResultsModal = () => setShowWaybackURLsResultsModal(true);
  const handleCloseWaybackURLsResultsModal = () => setShowWaybackURLsResultsModal(false);
  
  const handleOpenArjunConfigModal = () => setShowArjunConfigModal(true);
  const handleCloseArjunConfigModal = () => setShowArjunConfigModal(false);
  const handleOpenArjunResultsModal = () => setShowArjunResultsModal(true);
  const handleCloseArjunResultsModal = () => setShowArjunResultsModal(false);
  
  
  const handleOpenX8ConfigModal = () => setShowX8ConfigModal(true);
  const handleCloseX8ConfigModal = () => setShowX8ConfigModal(false);
  const handleOpenX8ResultsModal = () => setShowX8ResultsModal(true);
  const handleCloseX8ResultsModal = () => setShowX8ResultsModal(false);
  const handleOpenGAUURLResultsModal = () => setShowGAUURLResultsModal(true);
  const handleCloseGAUURLResultsModal = () => setShowGAUURLResultsModal(false);
  const handleOpenGoSpiderURLResultsModal = () => setShowGoSpiderURLResultsModal(true);
  const handleCloseGoSpiderURLResultsModal = () => setShowGoSpiderURLResultsModal(false);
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
      const response = await fetch(`/api/consolidated-endpoints/${activeTarget.id}/consolidate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' }
      });
      if (!response.ok) throw new Error(await response.text() || 'Failed to start consolidation');

      const { scan_id: scanId } = await response.json();

      const poll = async () => {
        try {
          const statusResp = await fetch(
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
      const response = await fetch(`/api/endpoint-scan/${activeTarget.id}`, {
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
        return;
      }
      if (!response.ok) throw new Error(await response.text() || 'Failed to start the endpoint scan');

      const { run_id: runId } = await response.json();
      // Shared poll loop, also used to resume tracking after a page refresh. It owns
      // isEndpointScanRunning and the dedupe ref from here on.
      pollEndpointScanRun(runId);
    } catch (err) {
      setEndpointWorkflowError(err.message);
      setIsEndpointScanRunning(false);
    }
  };

  // Operator stop. The server flips the run and its active sub-scan to cancelled; the poll loop sees
  // the terminal status and clears the running state, so there is no separate UI bookkeeping here.
  const handleCancelEndpointScan = async () => {
    const runId = endpointScanRun?.run_id;
    if (!activeTarget || !runId) return;
    try {
      await fetch(`/api/endpoint-scan/${activeTarget.id}/cancel/${runId}`, { method: 'POST' });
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
  // number sits at 0 for a long first pass and then jumps. That is why this falls back to words
  // rather than rendering "0/64", which reads as stuck -- the same reason the Investigate label
  // below says "Validating..." until it has a real count. The spinner beside it carries liveness;
  // the number carries progress only once there is progress to report.
  const paramScanProgressLabel = useCallback((scan) => {
    const total = scan?.total_endpoints;
    const done = scan?.processed_endpoints;
    if (!total) return 'Scanning...';
    if (!done) return `Scanning 0/${total}`;
    return `Scanned ${done}/${total}`;
  }, []);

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
      const resp = await fetch(`/api/endpoint-validation/${activeTarget.id}/latest`);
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
      try {
        const statusResp = await fetch(`/api/endpoint-scan/${activeTarget.id}/status/${runId}`);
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
      const resp = await fetch(`/api/endpoint-scan/${activeTarget.id}/latest`);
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
      const response = await fetch(`/api/consolidated-endpoints/${activeTarget.id}`);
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
      window.open(activeTarget.scope_target, '_blank');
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
        fetch(`/api/manual-crawl/hosts/${activeTarget.id}`),
        fetch(`/api/manual-crawl/endpoints/${activeTarget.id}`)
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
      const response = await fetch(`/api/manual-crawl/sessions/${activeTarget.id}`);
      if (response.ok) {
        const sessions = await response.json();
        // `is_live` is heartbeat-derived, not just status='active'. A browser extension whose MV3
        // service worker was terminated leaves the row 'active' forever, which used to make this
        // card claim it was recording when nothing was being captured.
        const hasLive = Array.isArray(sessions) && sessions.some(s => s.is_live);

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
      } else {
        manualCrawlWasLiveRef.current = false;
        setManualCrawlConnected(false);
      }
    } catch (err) {
      console.error('Error checking manual crawl connection:', err);
      setManualCrawlConnected(false);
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
        const mechanismsResponse = await fetch(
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
        const objectsResponse = await fetch(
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
        const controlsResponse = await fetch(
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
      const res = await fetch(`/api/flow-metrics/${activeTarget.id}`);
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
      const res = await fetch(`/api/flow-detection/${targetId}/status`);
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
      const res = await fetch(`/api/flow-detection/${targetId}/run`, {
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
      await fetch(`/api/flow-detection/${activeTarget.id}/cancel`, { method: 'POST' });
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
        const res = await fetch(`/api/flow-detection/${targetId}/status`);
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

  // The run panel under the card's buttons. Live runs get a progress bar; finished ones get a one-line
  // summary the operator can dismiss. Nothing here sends a request - it reads /status.
  const renderDetectRunStatus = () => {
    const s = detectRun || {};
    const planned = Number(s.planned || 0);
    const sent = Number(s.sent || 0);
    const pct = planned > 0 ? Math.min(100, Math.round((sent / planned) * 100)) : 0;
    const dismiss = () => { stopDetectPolling(); setDetectRun(null); };

    // Running or starting: one compact centered line with a slim progress bar, the same shape the
    // Consolidate Attack Vectors card uses for its probe, and a link-style cancel rather than a button.
    if (s.status === 'starting' || detectRunLive) {
      const cancelling = s.status === 'cancelling';
      return (
        <div className="small text-center w-100">
          <div className="text-white-50 mb-1">
            <Spinner animation="border" size="sm" className="me-2" />
            {s.status === 'starting'
              ? 'starting active flow detection'
              : cancelling
                ? 'cancelling'
                : `detecting flows ${sent.toLocaleString()}${planned ? ` of ${planned.toLocaleString()}` : ''}`}
            {s.status !== 'starting' && !cancelling && s.redirects
              ? `, ${Number(s.redirects).toLocaleString()} redirects` : ''}
            {s.status !== 'starting' && !cancelling && (
              <Button
                variant="link"
                className="p-0 ms-2 text-danger small align-baseline"
                onClick={handleCancelDetectFlows}
              >
                cancel
              </Button>
            )}
          </div>
          <ProgressBar
            now={planned > 0 ? pct : 100}
            striped
            animated
            variant={cancelling ? 'warning' : 'danger'}
            style={{ height: '6px' }}
          />
        </div>
      );
    }

    // Terminal: one coloured line with a dismiss link, not a full alert box.
    let color = 'rgba(255,255,255,0.55)';
    let text = '';
    if (s.status === 'completed') {
      color = '#20c997';
      text = `detection complete: ${sent.toLocaleString()} request${sent === 1 ? '' : 's'} sent`
        + (s.redirects ? `, ${Number(s.redirects).toLocaleString()} redirect${s.redirects === 1 ? '' : 's'}` : '')
        + (s.errors ? `, ${Number(s.errors).toLocaleString()} error${s.errors === 1 ? '' : 's'}` : '');
    } else if (s.status === 'aborted') {
      color = '#fd7e14';
      text = `detection aborted after ${sent.toLocaleString()} request${sent === 1 ? '' : 's'}`
        + (s.abort_reason ? `: ${s.abort_reason}` : '');
    } else if (s.status === 'cancelled') {
      text = `detection cancelled after ${sent.toLocaleString()} request${sent === 1 ? '' : 's'}`;
    } else if (s.status === 'error') {
      color = '#dc3545';
      text = s.last_error || 'the detection run failed';
    } else {
      // idle after a run we were showing - nothing to say.
      return null;
    }

    return (
      <div className="small text-center w-100" style={{ color }}>
        {text}
        <Button
          variant="link"
          className="p-0 ms-2 text-white-50 small align-baseline"
          onClick={dismiss}
        >
          dismiss
        </Button>
      </div>
    );
  };

  // XSS. One status object per tool, keyed by tool key, holding both the eligibility figures (which
  // exist before any scan has run, so the card can say 27/71 up front) and the latest run.
  const [vectorToolStatus, setVectorToolStatus] = useState({});
  const [vectorTool, setVectorTool] = useState(null);
  const [showVectorConfigModal, setShowVectorConfigModal] = useState(false);
  const [showVectorResultsModal, setShowVectorResultsModal] = useState(false);

  const loadAttackVectorCounts = useCallback(async () => {
    if (!activeTarget) return;
    try {
      const res = await fetch(`/api/attack-vectors/${activeTarget.id}/summary`);
      if (res.ok) setAttackVectorCounts(await res.json());
      // Coverage is fetched alongside the totals because a total on its own is misleading: 54
      // vectors reads as thorough right up until you notice that none of them is a header.
      const cov = await fetch(`/api/attack-vectors/${activeTarget.id}/coverage`);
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
      const res = await fetch(`/api/attack-vectors/${activeTarget.id}/reflection-probe/status`);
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
      const res = await fetch(`/api/attack-vectors/${activeTarget.id}/reflection-probe`,
        { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        // The server's own sentence, not a replacement for it: it says whether there is nothing to
        // probe, or a run already going and which one, and both are the answer the operator needs.
        const why = data.message || `The reflection probe could not be started (${res.status}).`;
        notify('Reflection probe failed', why, 'warning');
        setAttackVectorReflectionError(why);
        setIsProbingReflection(false);
        return;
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
    }
  };

  // Stopping a run mid-flight. COOPERATIVE on the server: the flag is read before each request, so
  // the verdicts already written survive and the inputs never reached stay not_probed rather than
  // being left to read as clean. Offered because the alternative, once an operator has started a
  // canary run against a live target, is closing the tab and hoping.
  const handleCancelReflectionProbe = async () => {
    if (!activeTarget) return;
    try {
      const res = await fetch(`/api/attack-vectors/${activeTarget.id}/reflection-probe/cancel`,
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
      const res = await fetch(`/api/triage/${activeTarget.id}/run/status`);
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

  // Cooperative on the server, same as the reflection cancel: every pair the run has not reached
  // is written as UNTESTED with a reason when the loop unwinds. A killed process would leave those
  // rows absent instead, and an absence reads as coverage nobody has.
  const handleCancelTriageRun = async () => {
    if (!activeTarget) return;
    try {
      const res = await fetch(`/api/triage/${activeTarget.id}/run/cancel`, { method: 'POST' });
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
      const res = await fetch(`/api/attack-vectors/${activeTarget.id}/consolidate`, { method: 'POST' });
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
      const res = await fetch(`/api/${category}/${activeTarget.id}/${toolKey}/status`);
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

  // The tools that are actually built. Everything else still says so rather than opening an empty
  // modal, because a Config screen with no settings in it is harder to read than a message.
  const startVectorToolScan = async (tool) => {
    const category = VECTOR_TOOL_CATEGORY.get(tool.key);
    if (!activeTarget || !category) return;
    try {
      const res = await fetch(`/api/${category}/${activeTarget.id}/${tool.key}/scan`, { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        notify(`${tool.name} scan failed`, data.message || 'The scan could not be started.', 'warning');
        return;
      }
      await loadVectorToolStatus(tool.key);
    } catch (err) {
      notify(`${tool.name} scan failed`, err.message, 'warning');
    }
  };

  const handleAttackToolAction = (action, tool) => {
    if (VECTOR_TOOL_CATEGORY.has(tool.key)) {
      if (action === 'Config') { setVectorTool(tool); setShowVectorConfigModal(true); return; }
      if (action === 'Results') { setVectorTool(tool); setShowVectorResultsModal(true); return; }
      startVectorToolScan(tool);
      return;
    }
    notify(`${tool.name}: ${action} not wired up yet`,
      `The card is in place; ${action.toLowerCase()} for ${tool.name} is not built yet.`, 'warning');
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
  const handleOpenAuthFlowModal = (categoryKey) => {
    setAuthFlowCategory(categoryKey);
    setShowAuthFlowModal(true);
  };
  const handleCloseAuthFlowModal = () => setShowAuthFlowModal(false);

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
  const handleOpenClientIdentityModal = () => setShowClientIdentityModal(true);
  const handleCloseClientIdentityModal = () => { setShowClientIdentityModal(false); fetchAuthzCounts(); };
  // Possible IDOR Targets = saved client identifiers; Possible ACV Targets is a placeholder until the
  // access-control (Policy/Role/Discretionary) work lands.
  const fetchAuthzCounts = async (targetId) => {
    const id = targetId || (activeTarget && activeTarget.id);
    if (!id) { setAuthzCounts({ patterns: 0, parameter: 0, rules: 0, forbidden: 0 }); return; }
    try {
      const res = await fetch(`/api/authz/summary/${id}`);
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
      const res = await fetch(`/api/auth-flows/${id}`);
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
      const res = await fetch(`/api/session-tokens/target/${id}/investigate`);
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
      const res = await fetch(`/api/application-questions/${id}/answers`);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) counts.questions = new Set(data.map((a) => a.question)).size;
      }
    } catch (error) { console.error('Error fetching application questions count:', error); }
    try {
      const res = await fetch(`/api/mechanisms/${id}/examples`);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) counts.mechanisms = new Set(data.map((m) => m.mechanism)).size;
      }
    } catch (error) { console.error('Error fetching mechanisms count:', error); }
    try {
      const res = await fetch(`/api/notable-objects/${id}`);
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data)) counts.notableObjects = data.length;
      }
    } catch (error) { console.error('Error fetching notable objects count:', error); }
    try {
      const res = await fetch(`/api/security-controls/${id}/notes`);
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
    if (!id) {
      setArchiveHostCounts({ waybackurls: null, gau: null, katana: null, gospider: null });
      return;
    }
    const next = {};
    await Promise.all(['waybackurls', 'gau', 'katana', 'gospider'].map(async (tool) => {
      try {
        const res = await fetch(`/api/scan-hosts/${tool}/${id}`);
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
      const res = await fetch(`/api/linkfinder-js-files/${id}`);
      setLinkFinderJS(res.ok ? await res.json() : null);
    } catch (error) {
      setLinkFinderJS(null);
    }

    try {
      const res = await fetch(`/api/tool-endpoint-counts/${id}`);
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
      const res = await fetch(`/api/threat-model/${id}`);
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
      const res = await fetch(`/api/flow-threat-links/${id}`);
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
      const res = await fetch(`/api/replay-request/${id}/flows?limit=${THREAT_FLOW_LIMIT}`);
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
      const res = await fetch(`/api/flow-threat-links/${id}`, {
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
            const response = await fetch(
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
            const response = await fetch(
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
                  const assetsResponse = await fetch(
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
    if (config && config.domains) {
      setDnsxSelectedDomainsCount(config.domains.length);
    }
    // Reload the complete config to recalculate wildcard domains count
    await loadDNSxConfig();
  };

  const loadDNSxConfig = async () => {
    if (!activeTarget?.id) return;

    try {
      const response = await fetch(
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
            const scopeTargetsResponse = await fetch(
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
                    const liveWebServersResponse = await fetch(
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
      const response = await fetch(
        `/api/dnsx-config/${activeTarget.id}`
      );
      
      if (!response.ok) {
        console.error('No DNSx configuration found');
        setToastTitle('Configuration Required');
        setToastMessage('Please configure domains in the DNSx configuration before starting the scan.');
        setShowToast(true);
        setTimeout(() => setShowToast(false), 5000);
        return;
      }

      const config = await response.json();
      
      if (!config.domains || config.domains.length === 0) {
        console.error('No domains configured for DNSx scan');
        setToastTitle('Configuration Required');
        setToastMessage('Please select domains in the DNSx configuration before starting the scan.');
        setShowToast(true);
        setTimeout(() => setShowToast(false), 5000);
        return;
      }

      await initiateDNSxCompanyScan(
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
      const response = await fetch(
        `/api/amass-enum-config/${activeTarget.id}`
      );
      
      if (!response.ok) {
        console.error('No Amass Enum configuration found');
        setToastTitle('Configuration Required');
        setToastMessage('Please configure domains in the Amass Enum configuration before starting the scan.');
        setShowToast(true);
        setTimeout(() => setShowToast(false), 5000);
        return;
      }

      const config = await response.json();
      
      if (!config.domains || config.domains.length === 0) {
        console.error('No domains configured for Amass Enum scan');
        setToastTitle('Configuration Required');
        setToastMessage('Please select domains in the Amass Enum configuration before starting the scan.');
        setShowToast(true);
        setTimeout(() => setShowToast(false), 5000);
        return;
      }

      await initiateAmassEnumCompanyScan(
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
    }
  };

  // G1.8: three identical duplicate Amass-Enum-Company scan effects were removed here (they
  // were exact copies of the canonical "Amass Enum Company scans useEffect" above and fired the
  // same ~3 network calls each on every target switch). The canonical one remains.

  return (
    <Container data-bs-theme="dark" className="App" style={{ padding: '20px' }}>
      <Ars0nFrameworkHeader
        onSettingsClick={handleOpenSettingsModal}
        onToolsClick={handleOpenToolsModal}
        onExportClick={handleOpenExportModal}
        onImportClick={handleOpenImportModal}
        onGlobalScansClick={() => setShowGlobalScansModal(true)}
        onNotesClick={() => setShowNotesModal(true)}
        onKnowledgeBaseClick={() => setShowKnowledgeBaseModal(true)}
        onAccountSecurityClick={() => setShowAccountSecurityModal(true)}
        onTeamAdminClick={() => setShowTeamAdminModal(true)}
        isGlobalScanRunning={isWildfireRunning || isSlowburnRunning}
      />
      <main>

      <ToastContainer 
        position="bottom-center"
        style={{ 
          position: 'fixed', 
          bottom: 20,
          left: '50%',
          transform: 'translateX(-50%)',
          zIndex: 1000,
          minWidth: '300px'
        }}
      >
        <Toast 
          show={showToast} 
          onClose={() => setShowToast(false)}
          className={`custom-toast ${!showToast ? 'hide' : ''}`}
          autohide
          delay={toastVariant === 'warning' ? 12000 : 3000}
        >
          <Toast.Header>
            {toastVariant === 'warning' ? (
              <MdWarning className="me-2" size={20} color="#ff0000" />
            ) : (
              <MdCheckCircle
                className="success-icon me-2"
                size={20}
                color="#ff0000"
              />
            )}
            <strong className="me-auto" style={{ 
              color: '#ff0000',
              fontSize: '0.95rem',
              letterSpacing: '0.5px'
            }}>
              {toastTitle}
            </strong>
          </Toast.Header>
          <Toast.Body style={{ color: '#ffffff' }}>
            <div className="d-flex align-items-center">
              {/* pre-wrap because a warning may name several steps, one per line. */}
              <span style={{ whiteSpace: 'pre-wrap' }}>{toastMessage}</span>
            </div>
          </Toast.Body>
        </Toast>
      </ToastContainer>

      {showModal && (<Suspense fallback={null}><AddScopeTargetModal
        show={showModal}
        handleClose={handleClose}
        selections={selections}
        handleSelect={handleSelect}
        handleFormSubmit={handleSubmit}
        errorMessage={errorMessage}
        showBackButton={true}
        onBackClick={handleBackToWelcome}
      /></Suspense>)}

      {showActiveModal && (<Suspense fallback={null}><SelectActiveScopeTargetModal
        showActiveModal={showActiveModal}
        handleActiveModalClose={handleActiveModalClose}
        scopeTargets={scopeTargets}
        activeTarget={activeTarget}
        handleActiveSelect={handleActiveSelect}
        handleDelete={handleDelete}
        onManageAccess={(target) => setAccessModalTarget(target)}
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

      {showGlobalScansModal && (<Suspense fallback={null}><GlobalScansModal
        show={showGlobalScansModal}
        handleClose={() => setShowGlobalScansModal(false)}
        scopeTargets={scopeTargets}
        isWildfireRunning={isWildfireRunning}
        wildfireProgress={wildfireProgress}
        onStartWildfire={startWildfire}
        onCancelWildfire={cancelWildfire}
        isSlowburnRunning={isSlowburnRunning}
        slowburnProgress={slowburnProgress}
        onStartSlowburn={startSlowburn}
        onCancelSlowburn={cancelSlowburn}
        setShowToast={setShowToast}
        autoScanCurrentStep={autoScanCurrentStep}
        consolidatedCount={consolidatedCount}
        mostRecentHttpxScan={mostRecentHttpxScan}
      /></Suspense>)}

      {showSettingsModal && (<Suspense fallback={null}><SettingsModal
        show={showSettingsModal}
        handleClose={handleCloseSettingsModal}
        initialTab={settingsModalInitialTab}
        onApiKeyDeleted={handleApiKeyDeleted}
      /></Suspense>)}

      {showToolsModal && (<Suspense fallback={null}><ToolsModal
        show={showToolsModal}
        handleClose={handleCloseToolsModal}
        initialTab={toolsModalInitialTab}
        initialUrls={toolsModalInitialUrls}
      /></Suspense>)}

      <Suspense fallback={<div />}>
        <ExportModal
          show={showExportModal}
          handleClose={handleCloseExportModal}
        />
      </Suspense>

      <Suspense fallback={<div />}>
        <ImportModal
          show={showImportModal}
          handleClose={handleCloseImportModal}
          onSuccess={handleImportSuccess}
          showBackButton={scopeTargets.length === 0}
          onBackClick={handleBackToWelcome}
        />
      </Suspense>

      <Suspense fallback={<div />}>
        <LaunchPadModal
          show={showLaunchPadModal}
          handleClose={handleCloseLaunchPadModal}
        />
      </Suspense>

      <Suspense fallback={<div />}>
        <WelcomeModal
          show={showWelcomeModal}
          handleClose={handleCloseWelcomeModal}
          onAddScopeTarget={handleWelcomeAddScopeTarget}
          onImportData={handleWelcomeImportData}
          onUploadConfig={handleWelcomeUploadConfig}
          onUseAPI={handleWelcomeUseAPI}
        />
      </Suspense>

      <Suspense fallback={<div />}>
        <ConfigUploadModal
          show={showConfigUploadModal}
          handleClose={handleCloseConfigUploadModal}
          onSuccess={handleConfigUploadSuccess}
          showBackButton={scopeTargets.length === 0}
          onBackClick={handleBackToWelcome}
        />
      </Suspense>

      <Suspense fallback={<div />}>
        <APIIntegrationModal
          show={showAPIIntegrationModal}
          handleClose={handleCloseAPIIntegrationModal}
          onSuccess={handleAPIIntegrationSuccess}
          showBackButton={scopeTargets.length === 0}
          onBackClick={handleBackToWelcome}
        />
      </Suspense>

      <Modal data-bs-theme="dark" show={showScanHistoryModal} onHide={handleCloseScanHistoryModal} size="xl">
        <Modal.Header closeButton>
          <Modal.Title className='text-danger'>Scan History</Modal.Title>
        </Modal.Header>
        <Modal.Body>
          <Table striped bordered hover>
            <thead>
              <tr>
                <th>Scan ID</th>
                <th>Execution Time</th>
                <th>Number of Results</th>
                <th>Created At</th>
              </tr>
            </thead>
            <tbody>
              {scanHistory.map((scan) => (
                <tr key={scan.scan_id}>
                  <td>{scan.scan_id || "ERROR"}</td>
                  <td>{getExecutionTime(scan.execution_time) || "---"}</td>
                  <td>{getResultLength(scan) || "---"}</td>
                  <td>{Date(scan.created_at) || "ERROR"}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        </Modal.Body>
      </Modal>

      <Modal data-bs-theme="dark" show={showRawResultsModal} onHide={handleCloseRawResultsModal} size="lg">
        <Modal.Header closeButton>
          <Modal.Title className='text-danger'>Raw Results</Modal.Title>
        </Modal.Header>
        <Modal.Body>
          <ListGroup>
            {rawResults.map((result, index) => (
              <ListGroup.Item key={index} className="text-white bg-dark">
                {result}
              </ListGroup.Item>
            ))}
          </ListGroup>
        </Modal.Body>
      </Modal>

      {showDNSRecordsModal && (<Suspense fallback={null}><DNSRecordsModal
        showDNSRecordsModal={showDNSRecordsModal}
        handleCloseDNSRecordsModal={handleCloseDNSRecordsModal}
        dnsRecords={dnsRecords}
      /></Suspense>)}

      {showSubdomainsModal && (<Suspense fallback={null}><SubdomainsModal
        showSubdomainsModal={showSubdomainsModal}
        handleCloseSubdomainsModal={handleCloseSubdomainsModal}
        subdomains={subdomains}
      /></Suspense>)}

      {showCloudDomainsModal && (<Suspense fallback={null}><CloudDomainsModal
        showCloudDomainsModal={showCloudDomainsModal}
        handleCloseCloudDomainsModal={handleCloseCloudDomainsModal}
        cloudDomains={cloudDomains}
      /></Suspense>)}

      {showInfraModal && (<Suspense fallback={null}><InfrastructureMapModal
        showInfraModal={showInfraModal}
        handleCloseInfraModal={handleCloseInfraModal}
        scanId={getLatestScanId(amassScans)}
      /></Suspense>)}

      {showAmassIntelResultsModal && (<Suspense fallback={null}><AmassIntelResultsModal
        showAmassIntelResultsModal={showAmassIntelResultsModal}
        handleCloseAmassIntelResultsModal={handleCloseAmassIntelResultsModal}
        amassIntelResults={mostRecentAmassIntelScan}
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
        httpxResults={mostRecentHttpxScan}
        onPopulateBurp={handleOpenToolsModalWithUrls}
      /></Suspense>)}

      {showGauResultsModal && (<Suspense fallback={null}><GauResultsModal
        showGauResultsModal={showGauResultsModal}
        handleCloseGauResultsModal={handleCloseGauResultsModal}
        gauResults={mostRecentGauScan}
      /></Suspense>)}

      {showSublist3rResultsModal && (<Suspense fallback={null}><Sublist3rResultsModal
        showSublist3rResultsModal={showSublist3rResultsModal}
        handleCloseSublist3rResultsModal={handleCloseSublist3rResultsModal}
        sublist3rResults={mostRecentSublist3rScan}
      /></Suspense>)}

      {showAssetfinderResultsModal && (<Suspense fallback={null}><AssetfinderResultsModal
        showAssetfinderResultsModal={showAssetfinderResultsModal}
        handleCloseAssetfinderResultsModal={handleCloseAssetfinderResultsModal}
        assetfinderResults={mostRecentAssetfinderScan}
      /></Suspense>)}

      {showCTLResultsModal && (<Suspense fallback={null}><CTLResultsModal
        showCTLResultsModal={showCTLResultsModal}
        handleCloseCTLResultsModal={handleCloseCTLResultsModal}
        ctlResults={mostRecentCTLScan}
      /></Suspense>)}

      <Modal show={showCTLApiErrorModal} onHide={() => setShowCTLApiErrorModal(false)} centered>
        <Modal.Header closeButton className="bg-dark border-secondary">
          <Modal.Title className="d-flex align-items-center gap-2">
            <i className="bi bi-exclamation-triangle-fill" style={{ color: '#ff9800' }} />
            <span className="text-white">CTL Scan - API Issue</span>
          </Modal.Title>
        </Modal.Header>
        <Modal.Body className="bg-dark text-white">
          <p>
            The CTL (Certificate Transparency Log) scan works by making an HTTP request to{' '}
            <a href="https://crt.sh" target="_blank" rel="noopener noreferrer" className="text-danger">crt.sh</a>,
            a public API that indexes SSL/TLS certificates from Certificate Transparency logs.
          </p>
          <p>
            The scan failed because the crt.sh API returned an error
            {(() => {
              const errScan = mostRecentCTLScan?.status === 'error' ? mostRecentCTLScan
                : mostRecentCTLCompanyScan?.status === 'error' ? mostRecentCTLCompanyScan : null;
              if (errScan?.stderr) {
                const match = errScan.stderr.match(/status code[:\s]*(\d+)/i);
                if (match) return <> (<code>HTTP {match[1]}</code>)</>;
              }
              return null;
            })()}.
            This typically happens when:
          </p>
          <ul>
            <li><strong>Rate limiting (429)</strong> - Too many requests have been made to crt.sh in a short period.</li>
            <li><strong>Server overload (503)</strong> - The crt.sh service is temporarily overwhelmed by traffic.</li>
            <li><strong>Timeout</strong> - The API took too long to respond for a large domain.</li>
          </ul>
          <p className="mb-0">
            This is not a bug in the framework. Simply <strong>wait a few minutes and try the scan again</strong>.
            The crt.sh API is a free community resource and occasionally struggles under heavy load.
          </p>
        </Modal.Body>
        <Modal.Footer className="bg-dark border-secondary">
          <Button variant="outline-danger" onClick={() => setShowCTLApiErrorModal(false)}>Got it</Button>
        </Modal.Footer>
      </Modal>

      {showCTLCompanyResultsModal && (<Suspense fallback={null}><CTLCompanyResultsModal
        showCTLCompanyResultsModal={showCTLCompanyResultsModal}
        handleCloseCTLCompanyResultsModal={handleCloseCTLCompanyResultsModal}
        ctlCompanyResults={mostRecentCTLCompanyScan}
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
        cloudEnumResults={mostRecentCloudEnumScan}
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
        mostRecentAmassEnumCompanyScan={mostRecentAmassEnumCompanyScan}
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
        mostRecentDNSxCompanyScan={mostRecentDNSxCompanyScan}
      /></Suspense>)}

      {showDNSxCompanyHistoryModal && (<Suspense fallback={null}><DNSxCompanyHistoryModal
        show={showDNSxCompanyHistoryModal}
        handleClose={handleCloseDNSxCompanyHistoryModal}
        scans={dnsxCompanyScans}
      /></Suspense>)}

      {showSubfinderResultsModal && (<Suspense fallback={null}><SubfinderResultsModal
        showSubfinderResultsModal={showSubfinderResultsModal}
        handleCloseSubfinderResultsModal={handleCloseSubfinderResultsModal}
        subfinderResults={mostRecentSubfinderScan}
      /></Suspense>)}

      {showShuffleDNSResultsModal && (<Suspense fallback={null}><ShuffleDNSResultsModal
        showShuffleDNSResultsModal={showShuffleDNSResultsModal}
        handleCloseShuffleDNSResultsModal={handleCloseShuffleDNSResultsModal}
        shuffleDNSResults={mostRecentShuffleDNSScan}
      /></Suspense>)}

      {showReconResultsModal && (<Suspense fallback={null}><ReconResultsModal
        showReconResultsModal={showReconResultsModal}
        handleCloseReconResultsModal={handleCloseReconResultsModal}
        amassResults={{ status: mostRecentAmassScan?.status, result: subdomains, execution_time: mostRecentAmassScan?.execution_time }}
        sublist3rResults={mostRecentSublist3rScan}
        assetfinderResults={mostRecentAssetfinderScan}
        gauResults={mostRecentGauScan}
        ctlResults={mostRecentCTLScan}
        subfinderResults={mostRecentSubfinderScan}
        shuffleDNSResults={mostRecentShuffleDNSScan}
        gospiderResults={mostRecentGoSpiderScan}
        subdomainizerResults={mostRecentSubdomainizerScan}
        cewlResults={mostRecentShuffleDNSCustomScan}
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
        httpxConfig={httpxScanConfig}
        onSaveConfig={handleSaveHttpxConfig}
      /></Suspense>)}

      {showCeWLResultsModal && (<Suspense fallback={null}><CeWLResultsModal
        showCeWLResultsModal={showCeWLResultsModal}
        handleCloseCeWLResultsModal={handleCloseCeWLResultsModal}
        cewlResults={mostRecentShuffleDNSCustomScan}
      /></Suspense>)}

      {showGoSpiderResultsModal && (<Suspense fallback={null}><GoSpiderResultsModal
        showGoSpiderResultsModal={showGoSpiderResultsModal}
        handleCloseGoSpiderResultsModal={handleCloseGoSpiderResultsModal}
        gospiderResults={mostRecentGoSpiderScan}
      /></Suspense>)}

      {showSubdomainizerResultsModal && (<Suspense fallback={null}><SubdomainizerResultsModal
        showSubdomainizerResultsModal={showSubdomainizerResultsModal}
        handleCloseSubdomainizerResultsModal={handleCloseSubdomainizerResultsModal}
        subdomainizerResults={mostRecentSubdomainizerScan}
      /></Suspense>)}

      {showScreenshotResultsModal && (<Suspense fallback={null}><ScreenshotResultsModal
        showScreenshotResultsModal={showScreenshotResultsModal}
        handleCloseScreenshotResultsModal={handleCloseScreenshotResultsModal}
        activeTarget={activeTarget}
        onPopulateBurp={handleOpenToolsModalWithUrls}
      /></Suspense>)}

      <Fade in={fadeIn}>
        <ManageScopeTargets
          handleOpen={handleOpen}
          handleActiveModalOpen={handleActiveModalOpen}
          activeTarget={activeTarget}
          scopeTargets={scopeTargets}
          getTypeIcon={getTypeIcon}
          onAutoScan={startAutoScan}
          isAutoScanning={isAutoScanning}
          isAutoScanPaused={isAutoScanPaused}
          isAutoScanPausing={isAutoScanPausing}
          isAutoScanCancelling={isAutoScanCancelling}
          setIsAutoScanPausing={setIsAutoScanPausing}
          setIsAutoScanCancelling={setIsAutoScanCancelling}
          autoScanCurrentStep={autoScanCurrentStep}
          mostRecentGauScanStatus={mostRecentGauScanStatus}
          consolidatedSubdomains={consolidatedSubdomains}
          mostRecentHttpxScan={mostRecentHttpxScan}
          onOpenAutoScanHistory={handleOpenAutoScanHistoryModal}
        />
      </Fade>

      {activeTarget && (
        <Fade className="mt-3" in={fadeIn}>
          <div>
            {activeTarget.type === 'Company' && (
              <div className="mb-4">
                <h3 className="text-danger mb-3">Company</h3>
                <h4 className="text-secondary mb-3 fs-5">ASN (On-Prem) Network Ranges</h4>
                <HelpMeLearn section="companyNetworkRanges" />
                <Row className="mb-4">
                  {[
                    {
                      name: 'Amass Intel',
                      link: 'https://github.com/OWASP/Amass',
                      description: 'Intelligence gathering and ASN enumeration for comprehensive network range discovery.',
                      isActive: true,
                      status: mostRecentAmassIntelScanStatus,
                      isScanning: isAmassIntelScanning,
                      onScan: startAmassIntelScan,
                      onResults: handleOpenAmassIntelResultsModal,
                      onHistory: handleOpenAmassIntelHistoryModal,
                      resultCount: (() => {
                        // If no scan exists, show 0 immediately
                        if (!mostRecentAmassIntelScan) return 0;
                        // If scan exists but state not yet populated, show 0 while fetching
                        return amassIntelNetworkRanges.length;
                      })(),
                      resultLabel: 'Network Ranges',
                      // The key this step is registered under in the server's Company tool registry.
                      // The modal asks the server what this tool can be configured with; nothing
                      // about its options lives in this file.
                      configTool: { key: 'amass_intel', name: 'Amass Intel' }
                    },
                    {
                      name: 'Metabigor',
                      link: 'https://github.com/j3ssie/metabigor',
                      description: 'OSINT tool for network intelligence gathering including ASN and IP range discovery.',
                      isActive: true,
                      status: mostRecentMetabigorCompanyScanStatus,
                      isScanning: isMetabigorCompanyScanning,
                      onScan: startMetabigorCompanyScan,
                      onResults: handleOpenMetabigorCompanyResultsModal,
                      onHistory: handleOpenMetabigorCompanyHistoryModal,
                      resultCount: (() => {
                        // If no scan exists, show 0 immediately  
                        if (!mostRecentMetabigorCompanyScan) return 0;
                        // If scan exists but state not yet populated, show 0 while fetching
                        return metabigorNetworkRanges.length;
                      })(),
                      resultLabel: 'Network Ranges',
                      configTool: { key: 'metabigor_company', name: 'Metabigor' }
                    }
                  ].map((tool, index) => (
                    <Col md={6} key={index}>
                      <Card className="shadow-sm h-100 text-center" style={{ minHeight: '250px' }}>
                        <Card.Body className="d-flex flex-column">
                          <Card.Title className="text-danger mb-3">
                            <a href={tool.link} className="text-danger text-decoration-none">
                              {tool.name}
                            </a>
                          </Card.Title>
                          <Card.Text className="text-white small fst-italic">
                            {tool.description}
                          </Card.Text>
                          <div className="mt-auto">
                            <div className="card-metric mb-3">
                              <div className="text-danger fw-bold fs-4">{tool.resultCount || 0}</div>
                              <div className="text-muted small card-metric-label">{tool.resultLabel}</div>
                            </div>
                            <div className="d-flex justify-content-between gap-2">
                              <Button
                                variant="outline-danger"
                                className="flex-fill"
                                onClick={tool.onHistory}
                              >
                                History
                              </Button>
                              {/* Between History and Scan, as asked. The modal is generic: it draws
                                  whatever the server's Company tool registry describes for this key,
                                  so no option, flag or default is named in this file. */}
                              {tool.configTool && (
                                <Button
                                  variant="outline-danger"
                                  className="flex-fill"
                                  onClick={() => setCompanyConfigTool(tool.configTool)}
                                >
                                  Config
                                </Button>
                              )}
                              <Button
                                variant="outline-danger"
                                className="flex-fill"
                                onClick={tool.onScan}
                                disabled={!tool.isActive || tool.disabled || tool.isScanning}
                                title={tool.disabledMessage}
                              >
                                <div className="btn-content">
                                  {tool.isScanning ? (
                                    <Spinner animation="border" size="sm" />
                                  ) : (
                                    'Scan'
                                  )}
                                </div>
                              </Button>
                              <Button 
                                variant="outline-danger" 
                                className="flex-fill" 
                                onClick={tool.onResults}
                              >
                                Results
                              </Button>
                            </div>
                          </div>
                        </Card.Body>
                      </Card>
                    </Col>
                  ))}
                </Row>
                
                <h4 className="text-secondary mb-3 fs-5">Discover Live Web Servers (On-Prem)</h4>
                <HelpMeLearn section="companyLiveWebServers" />
                <Row className="mb-4">
                  <Col>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger fs-4 mb-3">Discover Live Web Servers (On-Prem)</Card.Title>
                        <Card.Text className="text-white small fst-italic mb-4">
                          Process discovered network ranges to identify live IP addresses and perform port scanning to discover active web servers within the organization's infrastructure.
                        </Card.Text>
                        <div className="text-danger mb-4">
                          <div className="row">
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{consolidatedNetworkRangesCount}</div>
                              <div className="text-muted small card-metric-label">Network Ranges</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{calculateEstimatedScanTime(consolidatedNetworkRanges)}</div>
                              <div className="text-muted small card-metric-label">Est. Scan Time</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{mostRecentIPPortScan?.live_web_servers_found || 0}</div>
                              <div className="text-muted small card-metric-label">Live Web Servers</div>
                            </div>
                          </div>
                        </div>
                        <div className="d-flex justify-content-between mt-auto gap-2">
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill" 
                            onClick={handleTrimNetworkRanges}
                          >
                            Trim Network Ranges
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill" 
                            onClick={handleConsolidateNetworkRanges}
                            disabled={isConsolidatingNetworkRanges}
                          >
                            <div className="btn-content">
                              {isConsolidatingNetworkRanges ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'Consolidate'}
                            </div>
                          </Button>
                          {/* The scanner's own configuration: which ranges and addresses the next
                              scan reaches, plus host discovery, port scanning, the web service probe
                              and concurrency. Every field on it comes from the server's registry. */}
                          <Button
                            variant="outline-danger"
                            className="flex-fill"
                            onClick={() => setShowIPPortScanConfigModal(true)}
                          >
                            Configure
                          </Button>
                          <Button
                            variant="outline-danger"
                            className="flex-fill"
                            onClick={handleDiscoverLiveIPs}
                            disabled={isIPPortScanning}
                          >
                            <div className="btn-content">
                              {isIPPortScanning ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'IP/Port Scan'}
                            </div>
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handlePortScanning}
                            disabled={isCompanyMetaDataScanning || 
                                     mostRecentCompanyMetaDataScanStatus === "pending" || 
                                     mostRecentCompanyMetaDataScanStatus === "running" ||
                                     !mostRecentIPPortScan?.live_web_servers_found ||
                                     mostRecentIPPortScan?.live_web_servers_found === 0}
                          >
                            <div className="btn-content">
                              {isCompanyMetaDataScanning || mostRecentCompanyMetaDataScanStatus === "pending" || mostRecentCompanyMetaDataScanStatus === "running" ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'Gather Metadata'}
                            </div>
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleLiveWebServersResults}
                            disabled={!mostRecentIPPortScan || !mostRecentIPPortScan.scan_id}
                          >
                            Results
                          </Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
                <h4 className="text-secondary mb-3 fs-5">Root Domain Discovery (No API Key)</h4>
                <HelpMeLearn section="companyRootDomainDiscovery" />
                <Row className="row-cols-1 row-cols-md-2 row-cols-lg-3 g-3 mb-4">
                  {[
                    { 
                      name: 'Google Dorking', 
                      link: 'https://www.google.com',
                      description: 'Advanced Google search techniques to discover company domains, subdomains, and exposed information using search operators.',
                      isActive: true,
                      status: mostRecentGoogleDorkingScanStatus,
                      isScanning: isGoogleDorkingScanning,
                      onManual: startGoogleDorkingManualScan,
                      onResults: handleOpenGoogleDorkingResultsModal,
                      onHistory: handleOpenGoogleDorkingHistoryModal,
                      resultCount: googleDorkingDomains.length,
                      isGoogleDorking: true
                    },
                    { 
                      name: 'CRT', 
                      link: 'https://crt.sh',
                      description: 'Certificate Transparency logs analysis for company domain discovery.',
                      isActive: true,
                      status: mostRecentCTLCompanyScanStatus,
                      isScanning: isCTLCompanyScanning,
                      onScan: startCTLCompanyScan,
                      onResults: handleOpenCTLCompanyResultsModal,
                      onHistory: handleOpenCTLCompanyHistoryModal,
                      resultCount: mostRecentCTLCompanyScan && mostRecentCTLCompanyScan.result ? 
                        mostRecentCTLCompanyScan.result.split('\n').filter(line => line.trim()).length : 0,
                      apiError: mostRecentCTLCompanyScanStatus === 'error',
                      onApiError: () => setShowCTLApiErrorModal(true)
                    },
                    { 
                      name: 'Reverse Whois', 
                      link: 'https://www.whoxy.com/reverse-whois/',
                      description: 'Reverse WHOIS lookup using Whoxy to find other domains registered by the same entity or contact information.',
                      isActive: true,
                      status: null,
                      isScanning: false,
                      onManual: startReverseWhoisManualScan,
                      onResults: handleOpenReverseWhoisResultsModal,
                      resultCount: reverseWhoisDomains.length,
                      isReverseWhois: true
                    }
                  ].map((tool, index) => (
                    <Col key={index}>
                      <Card className="shadow-sm h-100 text-center" style={{ minHeight: '250px' }}>
                        <Card.Body className="d-flex flex-column">
                          <Card.Title className="text-danger mb-3 d-flex align-items-center justify-content-center gap-2">
                            <a href={tool.link} className="text-danger text-decoration-none">
                              {tool.name}
                            </a>
                            {tool.apiError && (
                              <i
                                className="bi bi-exclamation-triangle-fill"
                                style={{ color: '#ff9800', cursor: 'pointer', fontSize: '1.1rem' }}
                                title="API error - click for details"
                                onClick={(e) => { e.stopPropagation(); tool.onApiError(); }}
                              />
                            )}
                          </Card.Title>
                          <Card.Text className="text-white small fst-italic">
                            {tool.description}
                          </Card.Text>
                          <div className="mt-auto">
                            <div className="card-metric mb-3">
                              <div className="text-danger fw-bold fs-4">{tool.resultCount || 0}</div>
                              <div className="text-muted small card-metric-label">Domains</div>
                            </div>
                            {tool.isGoogleDorking ? (
                              <div className="d-flex justify-content-between gap-2">
                                <Button
                                  variant="outline-danger"
                                  className="flex-fill"
                                  onClick={tool.onManual}
                                >
                                  Manual
                                </Button>
                                <Button 
                                  variant="outline-danger" 
                                  className="flex-fill" 
                                  onClick={tool.onResults}
                                >
                                  Results
                                </Button>
                              </div>
                            ) : tool.isReverseWhois ? (
                              <div className="d-flex justify-content-between gap-2">
                                <Button
                                  variant="outline-danger"
                                  className="flex-fill"
                                  onClick={tool.onManual}
                                >
                                  Manual
                                </Button>
                                <Button 
                                  variant="outline-danger" 
                                  className="flex-fill" 
                                  onClick={tool.onResults}
                                >
                                  Results
                                </Button>
                              </div>
                            ) : (
                              <div className="d-flex justify-content-between gap-2">
                                <Button 
                                  variant="outline-danger" 
                                  className="flex-fill" 
                                  onClick={tool.onHistory}
                                >
                                  History
                                </Button>
                                <Button
                                  variant="outline-danger"
                                  className="flex-fill"
                                  onClick={tool.onScan}
                                  disabled={tool.isScanning || tool.status === "pending"}
                                >
                                  <div className="btn-content">
                                    {tool.isScanning || tool.status === "pending" ? (
                                      <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                    ) : 'Scan'}
                                  </div>
                                </Button>
                                <Button 
                                  variant="outline-danger" 
                                  className="flex-fill" 
                                  onClick={tool.onResults}
                                >
                                  Results
                                </Button>
                              </div>
                            )}
                          </div>
                        </Card.Body>
                      </Card>
                    </Col>
                  ))}
                </Row>
                
                <div className="d-flex justify-content-between align-items-center mb-3">
                  <h4 className="text-secondary fs-5 mb-0">Root Domain Discovery (API Key)</h4>
                  <Button 
                    variant="outline-danger" 
                    size="sm"
                    onClick={() => setShowAPIKeysConfigModal(true)}
                  >
                    Configure API Keys
                  </Button>
                </div>
                <HelpMeLearn section="companyRootDomainDiscoveryAPI" />
                <Row className="row-cols-1 row-cols-md-2 row-cols-xl-4 g-3 mb-4">
                  {[
                    { 
                      name: 'SecurityTrails', 
                      link: 'https://securitytrails.com',
                      description: 'SecurityTrails is a comprehensive DNS, domain, and IP data provider that helps security teams discover and monitor their digital assets.',
                      isActive: true,
                      status: mostRecentSecurityTrailsCompanyScanStatus,
                      isScanning: isSecurityTrailsCompanyScanning,
                      onScan: startSecurityTrailsCompanyScan,
                      onResults: handleOpenSecurityTrailsCompanyResultsModal,
                      onHistory: handleOpenSecurityTrailsCompanyHistoryModal,
                      resultCount: mostRecentSecurityTrailsCompanyScan && mostRecentSecurityTrailsCompanyScan.result ? 
                        (() => {
                          try {
                            const parsed = JSON.parse(mostRecentSecurityTrailsCompanyScan.result);
                            return parsed && parsed.domains ? parsed.domains.length : 0;
                          } catch (e) {
                            return 0;
                          }
                        })() : 0,
                      disabled: !hasSecurityTrailsApiKey,
                      disabledMessage: !hasSecurityTrailsApiKey ? 'SecurityTrails API key not configured' : null
                    },
                    { 
                      name: 'GitHub Recon Tools', 
                      link: 'https://github.com/gwen001/github-search',
                      description: 'Looks for organization mentions and domain patterns in public GitHub repos to discover config files, email addresses, or links to other root domains.',
                      isActive: true,
                      status: mostRecentGitHubReconScanStatus,
                      isScanning: isGitHubReconScanning,
                      onScan: startGitHubReconScan,
                      onResults: handleOpenGitHubReconResultsModal,
                      onHistory: handleOpenGitHubReconHistoryModal,
                      resultCount: mostRecentGitHubReconScan && mostRecentGitHubReconScan.result ? 
                        (() => {
                          try {
                            // Handle null, undefined, or empty string cases
                            if (!mostRecentGitHubReconScan.result || mostRecentGitHubReconScan.result === '' || 
                                mostRecentGitHubReconScan.result === 'undefined' || mostRecentGitHubReconScan.result === 'null') {
                              return 0;
                            }
                            
                            const parsed = JSON.parse(mostRecentGitHubReconScan.result);
                            
                            // Handle different possible result structures
                            if (Array.isArray(parsed)) {
                              return parsed.length;
                            } else if (parsed.domains && Array.isArray(parsed.domains)) {
                              return parsed.domains.length;
                            }
                            
                            return 0;
                          } catch (e) {
                            return 0;
                          }
                        })() : 0,
                      disabled: !hasGitHubApiKey,
                      disabledMessage: !hasGitHubApiKey ? 'GitHub API key not configured' : null
                    },
                    { 
                      name: 'Shodan CLI / API', 
                      link: 'https://shodan.io',
                      description: 'Search engine for internet-connected devices and services.',
                      isActive: true,
                      status: mostRecentShodanCompanyScanStatus,
                      isScanning: isShodanCompanyScanning,
                      onScan: startShodanCompanyScan,
                      onResults: handleOpenShodanCompanyResultsModal,
                      onHistory: handleOpenShodanCompanyHistoryModal,
                      resultCount: mostRecentShodanCompanyScan && mostRecentShodanCompanyScan.result ? 
                        (() => {
                          try {
                            const parsed = JSON.parse(mostRecentShodanCompanyScan.result);
                            return parsed && parsed.domains ? parsed.domains.length : 0;
                          } catch (e) {
                            return 0;
                          }
                        })() : 0,
                      disabled: !hasShodanApiKey,
                      disabledMessage: !hasShodanApiKey ? 'Shodan API key not configured' : null
                    },
                    { 
                      name: 'Censys', 
                      link: 'https://censys.io',
                      description: 'Censys helps security teams discover, monitor, and analyze assets to prevent exposure and reduce risk.',
                      isActive: true,
                      status: mostRecentCensysCompanyScanStatus,
                      isScanning: isCensysCompanyScanning,
                      onScan: startCensysCompanyScan,
                      onResults: handleOpenCensysCompanyResultsModal,
                      onHistory: handleOpenCensysCompanyHistoryModal,
                      resultCount: mostRecentCensysCompanyScan && mostRecentCensysCompanyScan.result ? 
                        (() => {
                          try {
                            const parsed = JSON.parse(mostRecentCensysCompanyScan.result);
                            return parsed && parsed.domains ? parsed.domains.length : 0;
                          } catch (e) {
                            return 0;
                          }
                        })() : 0,
                      disabled: !hasCensysApiKey,
                      disabledMessage: !hasCensysApiKey ? 'Censys API key not configured' : null
                    },
                  ].map((tool, index) => (
                    <Col key={index}>
                      <Card className="shadow-sm h-100 text-center position-relative" style={{ minHeight: '250px' }}>
                        {(tool.name === 'Shodan CLI / API' || tool.name === 'Censys') && (
                          <div className="position-absolute" style={{ top: '10px', right: '10px', zIndex: 1 }}>
                            <i className="bi bi-currency-dollar text-danger" style={{ fontSize: '1.2rem' }} title="Requires paid API key"></i>
                          </div>
                        )}
                        <Card.Body className="d-flex flex-column">
                          <Card.Title className="text-danger mb-3">
                            <a href={tool.link} className="text-danger text-decoration-none">
                              {tool.name}
                            </a>
                          </Card.Title>
                          <Card.Text className="text-white small fst-italic">
                            {tool.description}
                          </Card.Text>
                          <div className="mt-auto">
                            <div className="card-metric mb-3">
                              <div className="text-danger fw-bold fs-4">{tool.resultCount || 0}</div>
                              <div className="text-muted small card-metric-label">Domains</div>
                            </div>
                            <div className="d-flex justify-content-between gap-2">
                              <Button 
                                variant="outline-danger" 
                                className="flex-fill" 
                                onClick={tool.onHistory}
                              >
                                History
                              </Button>
                              <Button
                                variant="outline-danger"
                                className="flex-fill"
                                onClick={tool.onScan}
                                disabled={!tool.isActive || tool.disabled || tool.isScanning}
                                title={tool.disabledMessage}
                              >
                                <div className="btn-content">
                                  {tool.isScanning ? (
                                    <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                  ) : (
                                    'Scan'
                                  )}
                                </div>
                              </Button>
                              <Button 
                                variant="outline-danger" 
                                className="flex-fill" 
                                onClick={tool.onResults}
                              >
                                Results
                              </Button>
                            </div>
                          </div>
                        </Card.Body>
                      </Card>
                    </Col>
                  ))}
                </Row>
                
                <h4 className="text-secondary mb-3 fs-5">Consolidate Root Domains</h4>
                <HelpMeLearn section="companyConsolidateRootDomains" />
                <Row className="mb-4">
                  <Col>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger fs-4 mb-3">Consolidate Root Domains</Card.Title>
                        <Card.Text className="text-white small fst-italic mb-4">
                          Each tool has discovered root domains for the company. Consolidate them into a single list of unique domains and then add them as Wildcard targets for subdomain enumeration.
                        </Card.Text>
                        <div className="text-danger mb-4">
                          <div className="row">
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{consolidatedCompanyDomainsCount}</div>
                              <div className="text-muted small card-metric-label">Unique Root Domains</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{
                                scopeTargets.filter(target => {
                                  if (target.type !== 'Wildcard' || !target.scope_target) return false;
                                  
                                  // Remove *. prefix if present to get the base domain
                                  const baseDomain = target.scope_target.startsWith('*.') 
                                    ? target.scope_target.substring(2) 
                                    : target.scope_target;
                                  
                                  // Check if this domain exists in consolidated company domains
                                  return consolidatedCompanyDomains.some(item => {
                                    const domain = typeof item === 'string' ? item : item.domain;
                                    return domain && domain.toLowerCase() === baseDomain.toLowerCase();
                                  });
                                }).length
                              }</div>
                              <div className="text-muted small card-metric-label">Wildcard Targets Created</div>
                            </div>
                          </div>
                        </div>
                        <div className="d-flex justify-content-between mt-auto gap-2">
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill" 
                            onClick={handleOpenTrimRootDomainsModal}
                          >
                            Trim Root Domains
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill" 
                            onClick={handleConsolidateCompanyDomains}
                            disabled={isConsolidatingCompanyDomains}
                          >
                            <div className="btn-content">
                              {isConsolidatingCompanyDomains ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'Consolidate'}
                            </div>
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleInvestigateRootDomains}
                            disabled={consolidatedCompanyDomainsCount === 0 || isInvestigateScanning}
                          >
                            <div className="btn-content">
                              {isInvestigateScanning ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'Investigate'}
                            </div>
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleValidateRootDomains}
                            disabled={true}
                          >
                            Validate
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleOpenAddWildcardTargetsModal}
                            disabled={consolidatedCompanyDomainsCount === 0}
                          >
                            Add Wildcard Target
                          </Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
                
                <h4 className="text-secondary mb-3 fs-5">Cloud Asset Enumeration (DNS)</h4>
                <HelpMeLearn section="companySubdomainEnumeration" />
                <Row className="row-cols-1 row-cols-md-2 g-3 mb-4">
                  <Col>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '300px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger fs-4 mb-3">
                          <a href="https://github.com/OWASP/Amass" className="text-danger text-decoration-none">
                            Amass Enum
                          </a>
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic mb-4">
                          Advanced DNS enumeration and cloud asset discovery using multiple techniques including DNS brute-forcing, reverse DNS, and certificate transparency.
                        </Card.Text>
                        <div className="text-danger mb-4">
                          <div className="row">
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{amassEnumScannedDomainsCount}</div>
                              <div className="text-muted small card-metric-label">Company Domains Scanned</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{amassEnumCompanyCloudDomains?.length || 0}</div>
                              <div className="text-muted small card-metric-label">Cloud Assets Discovered</div>
                            </div>
                          </div>
                        </div>
                        <div className="d-flex justify-content-between mt-auto gap-2">
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenAmassEnumConfigModal}>Config</Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenAmassEnumCompanyHistoryModal}>History</Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={startAmassEnumCompanyScan}
                            disabled={isAmassEnumCompanyScanning || mostRecentAmassEnumCompanyScanStatus === "pending" || mostRecentAmassEnumCompanyScanStatus === "running"}
                          >
                            <div className="btn-content">
                              {isAmassEnumCompanyScanning || mostRecentAmassEnumCompanyScanStatus === "pending" || mostRecentAmassEnumCompanyScanStatus === "running" ? (
                                <Spinner animation="border" size="sm" />
                              ) : (
                                'Scan'
                              )}
                            </div>
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill" 
                            onClick={handleOpenAmassEnumCompanyResultsModal}
                          >
                            Results
                          </Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                  <Col>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '300px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger fs-4 mb-3">
                          <a href="https://github.com/projectdiscovery/dnsx" className="text-danger text-decoration-none">
                            DNSx
                          </a>
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic mb-4">
                          Fast and multi-purpose DNS toolkit for running multiple DNS queries and comprehensive DNS record discovery through advanced resolution techniques.
                        </Card.Text>
                        <div className="text-danger mb-4">
                          <div className="row">
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{dnsxScannedDomainsCount}</div>
                              <div className="text-muted small card-metric-label">Company Domains Scanned</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{dnsxCompanyDnsRecords?.length || 0}</div>
                              <div className="text-muted small card-metric-label">DNS Records Discovered</div>
                            </div>
                          </div>
                        </div>
                        <div className="d-flex justify-content-between mt-auto gap-2">
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenDNSxConfigModal}>Config</Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenDNSxCompanyHistoryModal}>History</Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={startDNSxCompanyScan}
                            disabled={isDNSxCompanyScanning || mostRecentDNSxCompanyScanStatus === "pending" || mostRecentDNSxCompanyScanStatus === "running"}
                          >
                            <div className="btn-content">
                              {isDNSxCompanyScanning || mostRecentDNSxCompanyScanStatus === "pending" || mostRecentDNSxCompanyScanStatus === "running" ? (
                                <Spinner animation="border" size="sm" />
                              ) : (
                                'Scan'
                              )}
                            </div>
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill" 
                            onClick={handleOpenDNSxCompanyResultsModal}
                          >
                            Results
                          </Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                <h4 className="text-secondary mb-3 fs-5">Cloud Asset Enumeration (Brute-Force & Crawl)</h4>
                <HelpMeLearn section="companyBruteForceCrawl" />
                <Row className="row-cols-1 row-cols-md-2 g-3 mb-4">
                  <Col>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '300px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger fs-4 mb-3">
                          <a href="https://github.com/initstring/cloud_enum" className="text-danger text-decoration-none">
                            Cloud Enum
                          </a>
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic mb-4">
                          Multi-cloud OSINT tool for enumerating public resources in AWS, Azure, and Google Cloud through brute-force techniques.
                        </Card.Text>
                        <div className="text-danger mb-4">
                          <div className="text-danger fw-bold fs-4">{(() => {
                            if (!mostRecentCloudEnumScan?.result) return 0;
                            try {
                              // Backend stores results as JSON array string, not newline-delimited JSON
                              const cloudAssets = JSON.parse(mostRecentCloudEnumScan.result);
                              if (Array.isArray(cloudAssets)) {
                                return cloudAssets.filter(asset => asset.platform && asset.target).length;
                              }
                              return 0;
                            } catch (error) {
                              return 0;
                            }
                          })()}</div>
                          <div className="text-muted small card-metric-label">Cloud Assets Discovered</div>
                        </div>
                        <div className="d-flex justify-content-between mt-auto gap-2">
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleOpenCloudEnumConfigModal}
                          >
                            Config
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleOpenCloudEnumHistoryModal}
                          >
                            History
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={startCloudEnumScan}
                            disabled={isCloudEnumScanning || mostRecentCloudEnumScanStatus === "pending" || mostRecentCloudEnumScanStatus === "running"}
                          >
                            {isCloudEnumScanning || mostRecentCloudEnumScanStatus === "pending" || mostRecentCloudEnumScanStatus === "running" ? (
                              <Spinner animation="border" size="sm" />
                            ) : (
                              'Scan'
                            )}
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleOpenCloudEnumResultsModal}
                          >
                            Results
                          </Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                  <Col>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '300px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger fs-4 mb-3">
                          <a href="https://github.com/projectdiscovery/katana" className="text-danger text-decoration-none">
                            Katana
                          </a>
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic mb-4">
                          Next-generation crawling and spidering framework designed for comprehensive web asset discovery and enumeration through intelligent crawling techniques.
                        </Card.Text>
                        <div className="text-danger mb-4">
                          <div className="text-danger fw-bold fs-4">{katanaCompanyCloudAssets ? katanaCompanyCloudAssets.length : 0}</div>
                          <div className="text-muted small card-metric-label">Cloud Assets Discovered</div>
                        </div>
                        <div className="d-flex justify-content-between mt-auto gap-2">
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleOpenKatanaCompanyConfigModal}
                          >
                            Config
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleOpenKatanaCompanyHistoryModal}
                          >
                            History
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={startKatanaCompanyScan}
                            disabled={isKatanaCompanyScanning || mostRecentKatanaCompanyScanStatus === "pending" || mostRecentKatanaCompanyScanStatus === "running"}
                          >
                            {isKatanaCompanyScanning || mostRecentKatanaCompanyScanStatus === "pending" || mostRecentKatanaCompanyScanStatus === "running" ? (
                              <Spinner animation="border" size="sm" />
                            ) : (
                              'Scan'
                            )}
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleOpenKatanaCompanyResultsModal}
                          >
                            Results
                          </Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                <h4 className="text-secondary mb-3 fs-5">{activeTarget.scope_target}'s Full Attack Surface</h4>
                <HelpMeLearn section="companyDecisionPoint" />
                <Row className="mb-4">
                  <Col>
                  <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                    <Card.Body className="d-flex flex-column">
                      <Card.Title className="text-danger fs-4 mb-3">{activeTarget.scope_target}'s Full Attack Surface</Card.Title>
                      <Card.Text className="text-white small fst-italic mb-4">
                        Comprehensive attack surface management and analysis for your company's digital footprint across all discovered assets, domains, and cloud resources.
                      </Card.Text>
                      <div className="text-danger mb-4">
                        <div className="row row-cols-2 row-cols-md-3 row-cols-xl-6 g-2">
                          <div className="col">
                            <div className="text-danger fw-bold fs-4">{attackSurfaceASNsCount}</div>
                            <div className="text-muted small card-metric-label">Autonomous System Numbers (ASNs)</div>
                          </div>
                          <div className="col">
                            <div className="text-danger fw-bold fs-4">{attackSurfaceNetworkRangesCount}</div>
                            <div className="text-muted small card-metric-label">Network Ranges</div>
                          </div>
                          <div className="col">
                            <div className="text-danger fw-bold fs-4">{attackSurfaceIPAddressesCount}</div>
                            <div className="text-muted small card-metric-label">IP Addresses</div>
                          </div>
                          <div className="col">
                            <div className="text-danger fw-bold fs-4">{attackSurfaceFQDNsCount}</div>
                            <div className="text-muted small card-metric-label">Domain Names</div>
                          </div>
                          <div className="col">
                            <div className="text-danger fw-bold fs-4">{attackSurfaceCloudAssetsCount}</div>
                            <div className="text-muted small card-metric-label">Cloud Asset Domains</div>
                          </div>
                          <div className="col">
                            <div className="text-danger fw-bold fs-4">{attackSurfaceLiveWebServersCount}</div>
                            <div className="text-muted small card-metric-label">Live Web Servers</div>
                          </div>
                        </div>
                      </div>
                      <div className="d-flex justify-content-between mt-auto gap-2">
                        <Button 
                          variant="outline-danger" 
                          className="flex-fill" 
                          onClick={handleConsolidateAttackSurface}
                          disabled={isConsolidatingAttackSurface}
                        >
                          {isConsolidatingAttackSurface ? (
                            <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                          ) : (
                            'Consolidate'
                          )}
                        </Button>
                        <Button 
                          variant="outline-danger" 
                          className="flex-fill" 
                          onClick={handleOpenManageAttackSurfaceModal}
                        >
                          Manage
                        </Button>
                        <Button 
                          variant="outline-danger" 
                          className="flex-fill" 
                          onClick={handleInvestigateFQDNs}
                          disabled={isInvestigatingFQDNs}
                        >
                          {isInvestigatingFQDNs ? (
                            <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                          ) : (
                            'Investigate'
                          )}
                        </Button>
                        <Button variant="outline-danger" className="flex-fill" onClick={handleOpenExploreAttackSurfaceModal}>Explore</Button>
                        <Button variant="outline-danger" className="flex-fill" onClick={handleOpenAttackSurfaceVisualizationModal}>Visualize</Button>
                      </div>
                    </Card.Body>
                  </Card>
                  </Col>
                </Row>

                <h4 className="text-secondary mb-3 fs-5">Nuclei Scanning</h4>
                <HelpMeLearn section="companyNucleiScanning" />
                <Row className="mb-4">
                  <Col>
                  <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger fs-4 mb-3">
                          <a href="https://github.com/projectdiscovery/nuclei" className="text-danger text-decoration-none">
                            Nuclei Scanning
                          </a>
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic mb-4">
                          Comprehensive vulnerability scanning across your entire company attack surface using Nuclei templates to identify security issues and potential bug bounty targets.
                        </Card.Text>
                        <div className="text-danger mb-4">
                          <div className="row row-cols-2 row-cols-md-3 row-cols-xl-5 g-2">
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getNucleiSelectedTargetsCount()}</div>
                              <div className="text-muted small card-metric-label">Selected Targets</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getNucleiSelectedTemplatesCount()}</div>
                              <div className="text-muted small card-metric-label">Selected Templates</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getNucleiEstimatedScanTime()}</div>
                              <div className="text-muted small card-metric-label">Estimated Scan Time</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getNucleiTotalFindings()}</div>
                              <div className="text-muted small card-metric-label">Total Findings</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getNucleiImpactfulFindings()}</div>
                              <div className="text-muted small card-metric-label">Impactful Findings</div>
                            </div>
                          </div>
                        </div>
                        <div className="d-flex justify-content-between mt-auto gap-2">
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenNucleiHistoryModal}>History</Button>
                          {/* Settings is the ENGINE flags (rate, concurrency, timeouts, retries).
                              Configure, next to it, is the existing targets-and-templates screen and
                              is untouched: two screens that both set templates is how a
                              configuration comes to contradict itself.

                              These settings deliberately live in wildcard_tool_settings, because ONE
                              nuclei runner serves both workflows and it loads by scope target id
                              alone. The modal says so on every tab. */}
                          <Button variant="outline-danger" className="flex-fill" onClick={() => setCompanyConfigTool({ key: 'nuclei', name: 'Nuclei' })}>Settings</Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenNucleiConfigModal}>Configure</Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            disabled={isNucleiScanDisabled() || isNucleiScanning}
                            onClick={startNucleiScan}
                          >
                            {isNucleiScanning ? (
                              <Spinner animation="border" size="sm" />
                            ) : (
                              'Scan'
                            )}
                          </Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenNucleiResultsModal}>Results</Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
              </div>
            )}
            {activeTarget.type === 'Wildcard' && (
              <div className="mb-4">
                <h3 className="text-danger mb-3">Wildcard</h3>
                <HelpMeLearn section="amass" />
                <Row className="mb-4">
                  <Col>
                    <Card className="shadow-sm" style={{ minHeight: '250px' }}>
                      <Card.Body className="d-flex flex-column justify-content-between">
                        <div>
                          <Card.Title className="text-danger fs-3 mb-3 text-center">
                            <a href="https://github.com/OWASP/Amass" className="text-danger text-decoration-none">
                              Amass Enum
                            </a>
                          </Card.Title>
                          <Card.Text className="text-white small fst-italic text-center">
                            A powerful subdomain enumeration and OSINT tool for in-depth reconnaissance.
                          </Card.Text>
                          {/* Liveness on its own row, the same shape as the Manual Crawling card:
                              it is a status, not a number, and it is the first thing an operator
                              looks for. While a scan runs this shows its elapsed time, so a long
                              Amass run is visibly progressing rather than merely "not finished". */}
                          <div className="text-center mt-2">
                            {amassScanRunning ? (
                              <div className="text-danger">
                                <Spinner animation="border" size="sm" className="me-2" />
                                <strong>Scan Running</strong>
                                {/* Live elapsed, not execution_time: that field is only written when
                                    the scan completes. Omitted rather than faked if the start time
                                    is unavailable. */}
                                {amassElapsed && <span className="text-muted ms-2">{amassElapsed}</span>}
                              </div>
                            ) : (
                              <div className="text-muted">
                                <i className="bi bi-circle-fill me-2" style={{ fontSize: '0.6rem' }}></i>
                                No Scan Running
                              </div>
                            )}
                          </div>

                          {/* The four numbers this tool produces, in the same big-number shape as
                              every other card in the three workflows. The scan id, status and
                              timestamp that used to share this space are still one click away in
                              Scan History, which is where a value nobody reads at a glance belongs. */}
                          <div className="mt-3 mb-3">
                            <Row className="text-center align-items-start">
                              <Col>
                                <div className="text-danger fw-bold fs-4">
                                  {getResultLength(scanHistory[scanHistory.length - 1]) || 0}
                                </div>
                                <div className="text-muted small card-metric-label">Total Results</div>
                              </Col>
                              <Col>
                                <div className={`fw-bold fs-4 ${cloudDomains.length ? 'text-danger' : 'text-secondary'}`}>
                                  {cloudDomains.length || 0}
                                </div>
                                <div className="text-muted small card-metric-label">Cloud Domains</div>
                              </Col>
                              <Col>
                                <div className={`fw-bold fs-4 ${subdomains.length ? 'text-danger' : 'text-secondary'}`}>
                                  {subdomains.length || 0}
                                </div>
                                <div className="text-muted small card-metric-label">Subdomains</div>
                              </Col>
                              <Col>
                                <div className={`fw-bold fs-4 ${dnsRecords.length ? 'text-danger' : 'text-secondary'}`}>
                                  {dnsRecords.length || 0}
                                </div>
                                <div className="text-muted small card-metric-label">DNS Records</div>
                              </Col>
                            </Row>
                          </div>
                        </div>
                        <div className="d-flex flex-wrap justify-content-between w-100 mt-3 gap-2">
                          <Button variant="outline-danger" className="flex-fill" onClick={() => setWildcardConfigTool({ key: 'amass', name: 'Amass' })}>Configure</Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenScanHistoryModal}>Scan History</Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenRawResultsModal}>Raw Results</Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenInfraModal}>Infrastructure</Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenDNSRecordsModal}>DNS Records</Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenSubdomainsModal}>Subdomains</Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenCloudDomainsModal}>Cloud Domains</Button>
                          <Button
                            variant="outline-danger"
                            className="flex-fill"
                            onClick={startAmassScan}
                            disabled={isScanning || mostRecentAmassScanStatus === "pending" ? true : false}
                          >
                            <div className="btn-content">
                              {isScanning || mostRecentAmassScanStatus === "pending" ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'Scan'}
                            </div>
                          </Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
                <h4 className="text-secondary mb-3 fs-5">Subdomain Scraping</h4>
                <HelpMeLearn section="subdomainScraping" />
                <Row className="row-cols-2 row-cols-md-3 row-cols-xl-5 g-3 mb-4">
                  {[
                    { name: 'Passive OSINT',
                      link: 'https://sidxparab.gitbook.io/subdomain-enumeration-guide/passive-enumeration/passive-sources',
                      isActive: true,
                      // The key this step is registered under in the server's Wildcard tool registry.
                      // The modal asks the server what that tool can be configured with; nothing about
                      // its options is decided here.
                      configTool: 'sublist3r',
                      status: mostRecentSublist3rScanStatus,
                      isScanning: isSublist3rScanning,
                      onScan: startSublist3rScan,
                      onResults: handleOpenSublist3rResultsModal,
                      resultCount: mostRecentSublist3rScan && mostRecentSublist3rScan.result ? 
                        mostRecentSublist3rScan.result.split('\n').filter(line => line.trim()).length : 0
                    },
                    { name: 'Assetfinder',
                      link: 'https://github.com/tomnomnom/assetfinder',
                      isActive: true,
                      configTool: 'assetfinder',
                      status: mostRecentAssetfinderScanStatus,
                      isScanning: isAssetfinderScanning,
                      onScan: startAssetfinderScan,
                      onResults: handleOpenAssetfinderResultsModal,
                      resultCount: mostRecentAssetfinderScan && mostRecentAssetfinderScan.result ? 
                        mostRecentAssetfinderScan.result.split('\n').filter(line => line.trim()).length : 0
                    },
                    { 
                      name: 'GAU',
                      link: 'https://github.com/lc/gau',
                      isActive: true,
                      configTool: 'gau',
                      status: mostRecentGauScanStatus,
                      isScanning: isGauScanning,
                      onScan: startGauScan,
                      onResults: handleOpenGauResultsModal,
                      resultCount: mostRecentGauScan && mostRecentGauScan.result ? 
                        (() => {
                          try {
                            const results = mostRecentGauScan.result.split('\n')
                              .filter(line => line.trim())
                              .map(line => JSON.parse(line));
                            const subdomainSet = new Set();
                            results.forEach(result => {
                              try {
                                const url = new URL(result.url);
                                subdomainSet.add(url.hostname);
                              } catch (e) {}
                            });
                            return subdomainSet.size;
                          } catch (e) {
                            return 0;
                          }
                        })() : 0
                    },
                    { 
                      name: 'CTL',
                      link: 'https://github.com/hannob/tlshelpers',
                      isActive: true,
                      configTool: 'ctl',
                      status: mostRecentCTLScanStatus,
                      isScanning: isCTLScanning,
                      onScan: startCTLScan,
                      onResults: handleOpenCTLResultsModal,
                      resultCount: mostRecentCTLScan && mostRecentCTLScan.result ? 
                        mostRecentCTLScan.result.split('\n').filter(line => line.trim()).length : 0,
                      apiError: mostRecentCTLScanStatus === 'error',
                      onApiError: () => setShowCTLApiErrorModal(true)
                    },
                    { name: 'Subfinder',
                      link: 'https://github.com/projectdiscovery/subfinder',
                      isActive: true,
                      configTool: 'subfinder',
                      status: mostRecentSubfinderScanStatus,
                      isScanning: isSubfinderScanning,
                      onScan: startSubfinderScan,
                      onResults: handleOpenSubfinderResultsModal,
                      resultCount: mostRecentSubfinderScan && mostRecentSubfinderScan.result ? 
                        mostRecentSubfinderScan.result.split('\n').filter(line => line.trim()).length : 0
                    }
                  ].map((tool, index) => (
                    <Col key={index}>
                      <Card className="shadow-sm h-100 text-center" style={{ minHeight: '250px' }}>
                        <Card.Body className="d-flex flex-column">
                          <Card.Title className="text-danger mb-3 d-flex align-items-center justify-content-center gap-2">
                            <a href={tool.link} className="text-danger text-decoration-none">
                              {tool.name}
                            </a>
                            {tool.apiError && (
                              <i
                                className="bi bi-exclamation-triangle-fill"
                                style={{ color: '#ff9800', cursor: 'pointer', fontSize: '1.1rem' }}
                                title="API error - click for details"
                                onClick={(e) => { e.stopPropagation(); tool.onApiError(); }}
                              />
                            )}
                          </Card.Title>
                          <Card.Text className="text-white small fst-italic">
                            {tool.name === 'GAU' ? 'Get All URLs - Fetch known URLs from AlienVault\'s Open Threat Exchange, the Wayback Machine, and Common Crawl.' : tool.name === 'Passive OSINT' ? 'Unions subdomains from multiple free, key-less passive OSINT sources.' : 'A subdomain enumeration tool that uses OSINT techniques.'}
                          </Card.Text>
                          <div className="mt-auto">
                            <div className="card-metric mb-3">
                              <div className="text-danger fw-bold fs-4">{tool.resultCount || 0}</div>
                              <div className="text-muted small card-metric-label">Subdomains</div>
                            </div>
                            {/* Three EQUAL-WIDTH icon buttons: gear, play, list. flex 1 1 0 gives
                                each exactly a third of the row whatever it contains, so they stay
                                the same size as one another. With all three as icons there is no
                                text to fit, which is what row-cols-5 could not afford: a fifth of a
                                card leaves about 41px of usable width once .btn padding is taken,
                                and "Results" does not fit in that at a readable size.
                                Every button carries title (hover) and aria-label (screen reader)
                                with the full word, because an icon alone is not a label. */}
                            <div className="d-flex gap-2 flex-nowrap btn-scrape-row">
                              <Button
                                variant="outline-danger"
                                className="btn-scrape"
                                onClick={() => setWildcardConfigTool({ key: tool.configTool, name: tool.name })}
                                disabled={!tool.isActive || !tool.configTool}
                                title="Config"
                                aria-label="Config"
                              >
                                <i className="bi bi-gear-fill"></i>
                              </Button>
                              <Button
                                variant="outline-danger"
                                className="btn-scrape"
                                onClick={tool.onScan}
                                disabled={!tool.isActive || tool.isScanning || tool.status === "pending"}
                                title="Scan"
                                aria-label="Scan"
                              >
                                <div className="btn-content">
                                  {tool.isScanning || tool.status === "pending"
                                    ? <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                    : <i className="bi bi-play-fill"></i>}
                                </div>
                              </Button>
                              <Button
                                variant="outline-danger"
                                className="btn-scrape"
                                onClick={tool.onResults}
                                disabled={!tool.isActive}
                                title="Results"
                                aria-label="Results"
                              >
                                <i className="bi bi-list-ul"></i>
                              </Button>
                            </div>
                          </div>
                        </Card.Body>
                      </Card>
                    </Col>
                  ))}
                </Row>
                <h4 className="text-secondary mb-3 fs-5">Consolidate Subdomains & Discover Live Web Servers - Round 1</h4>
                <HelpMeLearn section="consolidationRound1" />
                <Row className="mb-4">
                  <Col>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger fs-4 mb-3">Consolidate Subdomains & Discover Live Web Servers</Card.Title>
                        <Card.Text className="text-white small fst-italic mb-4">
                          Each tool has discovered a list of subdomains. Review the results, consolidate them into a single list, and discover live web servers.
                        </Card.Text>
                        <div className="text-danger mb-4">
                          <div className="row">
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{consolidatedCount}</div>
                              <div className="text-muted small card-metric-label">Unique Subdomains</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getHttpxResultsCount(mostRecentHttpxScan)}</div>
                              <div className="text-muted small card-metric-label">Live Web Servers</div>
                            </div>
                          </div>
                        </div>
                        <div className="d-flex justify-content-between mt-auto gap-2">
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill" 
                            onClick={handleConsolidate}
                            disabled={isConsolidating}
                          >
                            <div className="btn-content">
                              {isConsolidating ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'Consolidate'}
                            </div>
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleOpenUniqueSubdomainsModal}
                            disabled={consolidatedSubdomains.length === 0}
                          >
                            Unique Subdomains
                          </Button>
                          <Button
                            variant="outline-danger"
                            className="flex-fill"
                            onClick={handleOpenConfigureHttpxModal}
                          >
                            {httpxScanConfig ? 'HTTPX Config' : 'Configure HTTPX'}
                          </Button>
                          <Button
                            variant="outline-danger"
                            className="flex-fill"
                            onClick={startHttpxScan}
                            disabled={isHttpxScanning || mostRecentHttpxScanStatus === "pending" || consolidatedSubdomains.length === 0}
                          >
                            <div className="btn-content">
                              {isHttpxScanning || mostRecentHttpxScanStatus === "pending" ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'HTTPX Scan'}
                            </div>
                          </Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenHttpxResultsModal}>Live Web Servers</Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
                <h4 className="text-secondary mb-3 fs-5">Brute-Force</h4>
                <HelpMeLearn section="bruteForce" />
                <Row className="justify-content-between mb-4">
                  {[
                    { 
                      name: 'ShuffleDNS',
                      link: 'https://github.com/projectdiscovery/shuffledns',
                      isActive: true,
                      configTool: 'shuffledns',
                      status: mostRecentShuffleDNSScanStatus,
                      isScanning: isShuffleDNSScanning,
                      onScan: startShuffleDNSScan,
                      onResults: handleOpenShuffleDNSResultsModal,
                      resultCount: mostRecentShuffleDNSScan && mostRecentShuffleDNSScan.result ? 
                        mostRecentShuffleDNSScan.result.split('\n').filter(line => line.trim()).length : 0
                    },
                    { 
                      name: 'CeWL',
                      link: 'https://github.com/digininja/CeWL',
                      isActive: true,
                      configTool: 'cewl',
                      status: mostRecentCeWLScanStatus,
                      isScanning: isCeWLScanning,
                      onScan: startCeWLScan,
                      onResults: handleOpenCeWLResultsModal,
                      resultCount: mostRecentShuffleDNSCustomScan && mostRecentShuffleDNSCustomScan.result ? 
                        mostRecentShuffleDNSCustomScan.result.split('\n').filter(line => line.trim()).length : 0
                    }
                  ].map((tool, index) => (
                    <Col md={6} className="mb-4" key={index}>
                      <Card className="shadow-sm h-100 text-center" style={{ minHeight: '150px' }}>
                        <Card.Body className="d-flex flex-column">
                          <Card.Title className="text-danger mb-3">
                            <a href={tool.link} className="text-danger text-decoration-none">
                              {tool.name}
                            </a>
                          </Card.Title>
                          <Card.Text className="text-white small fst-italic">
                            {tool.name === 'ShuffleDNS' ? 
                              'A subdomain resolver tool that utilizes massdns for resolving subdomains.' :
                              'A custom word list generator for target-specific wordlists.'}
                          </Card.Text>
                          {tool.isActive && (
                            <div className="card-metric mb-3">
                              <div className="text-danger fw-bold fs-4">{tool.resultCount || 0}</div>
                              <div className="text-muted small card-metric-label">Subdomains</div>
                            </div>
                          )}
                          <div className="d-flex justify-content-between mt-auto gap-2">
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={() => setWildcardConfigTool({ key: tool.configTool, name: tool.name })}
                              disabled={!tool.configTool}
                            >
                              Config
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={tool.onScan}
                              disabled={!tool.isActive || tool.isScanning || tool.status === "pending"}
                            >
                              <div className="btn-content">
                                {tool.isScanning || tool.status === "pending" ? (
                                  <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                ) : 'Scan'}
                              </div>
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={tool.onResults}
                              disabled={!tool.isActive || !tool.resultCount}
                            >
                              Results
                            </Button>
                          </div>
                        </Card.Body>
                      </Card>
                    </Col>
                  ))}
                </Row>
                <h4 className="text-secondary mb-3 fs-5">Consolidate Subdomains & Discover Live Web Servers - Round 2</h4>
                <HelpMeLearn section="consolidationRound2" />
                <Row className="mb-4">
                  <Col>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger fs-4 mb-3">Consolidate Subdomains & Discover Live Web Servers</Card.Title>
                        <Card.Text className="text-white small fst-italic mb-4">
                          Each tool has discovered a list of subdomains. Review the results, consolidate them into a single list, and discover live web servers.
                        </Card.Text>
                        <div className="text-danger mb-4">
                          <div className="row">
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{consolidatedCount}</div>
                              <div className="text-muted small card-metric-label">Unique Subdomains</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getHttpxResultsCount(mostRecentHttpxScan)}</div>
                              <div className="text-muted small card-metric-label">Live Web Servers</div>
                            </div>
                          </div>
                        </div>
                        <div className="d-flex justify-content-between mt-auto gap-2">
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill" 
                            onClick={handleConsolidate}
                            disabled={isConsolidating}
                          >
                            <div className="btn-content">
                              {isConsolidating ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'Consolidate'}
                            </div>
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleOpenUniqueSubdomainsModal}
                            disabled={consolidatedSubdomains.length === 0}
                          >
                            Unique Subdomains
                          </Button>
                          <Button
                            variant="outline-danger"
                            className="flex-fill"
                            onClick={handleOpenConfigureHttpxModal}
                          >
                            {httpxScanConfig ? 'HTTPX Config' : 'Configure HTTPX'}
                          </Button>
                          <Button
                            variant="outline-danger"
                            className="flex-fill"
                            onClick={startHttpxScan}
                            disabled={isHttpxScanning || mostRecentHttpxScanStatus === "pending" || consolidatedSubdomains.length === 0}
                          >
                            <div className="btn-content">
                              {isHttpxScanning || mostRecentHttpxScanStatus === "pending" ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'HTTPX Scan'}
                            </div>
                          </Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenHttpxResultsModal}>Live Web Servers</Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
                <h4 className="text-secondary mb-3 fs-5">JavaScript/Link Discovery</h4>
                <HelpMeLearn section="javascriptDiscovery" />
                <Row className="justify-content-between mb-4">
                  {[
                    { 
                      name: 'GoSpider',
                      link: 'https://github.com/jaeles-project/gospider',
                      isActive: true,
                      configTool: 'gospider',
                      status: mostRecentGoSpiderScanStatus,
                      isScanning: isGoSpiderScanning,
                      onScan: startGoSpiderScan,
                      onResults: handleOpenGoSpiderResultsModal,
                      resultCount: mostRecentGoSpiderScan && mostRecentGoSpiderScan.result ? 
                        mostRecentGoSpiderScan.result.split('\n').filter(line => line.trim()).length : 0
                    },
                    { 
                      name: 'Subdomainizer',
                      link: 'https://github.com/nsonaniya2010/SubDomainizer',
                      isActive: true,
                      configTool: 'subdomainizer',
                      status: mostRecentSubdomainizerScanStatus,
                      isScanning: isSubdomainizerScanning,
                      onScan: startSubdomainizerScan,
                      onResults: handleOpenSubdomainizerResultsModal,
                      resultCount: mostRecentSubdomainizerScan && mostRecentSubdomainizerScan.result ? 
                        mostRecentSubdomainizerScan.result.split('\n').filter(line => line.trim()).length : 0
                    }
                  ].map((tool, index) => (
                    <Col md={6} className="mb-4" key={index}>
                      <Card className="shadow-sm h-100 text-center" style={{ minHeight: '150px' }}>
                        <Card.Body className="d-flex flex-column">
                          <Card.Title className="text-danger mb-3">
                            <a href={tool.link} className="text-danger text-decoration-none">
                              {tool.name}
                            </a>
                          </Card.Title>
                          <Card.Text className="text-white small fst-italic">
                            A fast web spider written in Go for web scraping and crawling.
                          </Card.Text>
                          {tool.isActive && (
                            <div className="card-metric mb-3">
                              <div className="text-danger fw-bold fs-4">{tool.resultCount || 0}</div>
                              <div className="text-muted small card-metric-label">Subdomains</div>
                            </div>
                          )}
                          <div className="d-flex justify-content-between mt-auto gap-2">
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={() => setWildcardConfigTool({ key: tool.configTool, name: tool.name })}
                              disabled={!tool.configTool}
                            >
                              Config
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={tool.onScan}
                              disabled={!tool.isActive || tool.isScanning || tool.status === "pending"}
                            >
                              <div className="btn-content">
                                {tool.isScanning || tool.status === "pending" ? (
                                  <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                ) : 'Scan'}
                              </div>
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={tool.onResults}
                              disabled={!tool.isActive || !tool.resultCount}
                            >
                              Results
                            </Button>
                          </div>
                        </Card.Body>
                      </Card>
                    </Col>
                  ))}
                </Row>
                <h4 className="text-secondary mb-3 fs-5">Consolidate Subdomains & Discover Live Web Servers - Round 3</h4>
                <HelpMeLearn section="consolidationRound3" />
                <Row className="mb-4">
                  <Col>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger fs-4 mb-3">Subdomain Discovery Results</Card.Title>
                        <Card.Text className="text-white small fst-italic mb-4">
                          Each tool has discovered additional subdomains through JavaScript analysis and link discovery. Review the results, consolidate them into a single list, and discover live web servers.
                        </Card.Text>
                        <div className="text-danger mb-4">
                          <div className="row">
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{consolidatedCount}</div>
                              <div className="text-muted small card-metric-label">Unique Subdomains</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getHttpxResultsCount(mostRecentHttpxScan)}</div>
                              <div className="text-muted small card-metric-label">Live Web Servers</div>
                            </div>
                          </div>
                        </div>
                        <div className="d-flex justify-content-between mt-auto gap-2">
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill" 
                            onClick={handleConsolidate}
                            disabled={isConsolidating}
                          >
                            <div className="btn-content">
                              {isConsolidating ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'Consolidate'}
                            </div>
                          </Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            onClick={handleOpenUniqueSubdomainsModal}
                            disabled={consolidatedSubdomains.length === 0}
                          >
                            Unique Subdomains
                          </Button>
                          <Button
                            variant="outline-danger"
                            className="flex-fill"
                            onClick={handleOpenConfigureHttpxModal}
                          >
                            {httpxScanConfig ? 'HTTPX Config' : 'Configure HTTPX'}
                          </Button>
                          <Button
                            variant="outline-danger"
                            className="flex-fill"
                            onClick={startHttpxScan}
                            disabled={isHttpxScanning || mostRecentHttpxScanStatus === "pending" || consolidatedSubdomains.length === 0}
                          >
                            <div className="btn-content">
                              {isHttpxScanning || mostRecentHttpxScanStatus === "pending" ? (
                                <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                              ) : 'HTTPX Scan'}
                            </div>
                          </Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenHttpxResultsModal}>Live Web Servers</Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
                <h4 className="text-secondary mb-3 fs-3 text-center">DECISION POINT</h4>
                <HelpMeLearn section="decisionPoint" />
                <Row className="mb-4">
                  <Col>
                    <Card className="shadow-sm" style={{ minHeight: '250px' }}>
                      <Card.Body className="d-flex flex-column justify-content-between">
                        <div>
                          <Card.Title className="text-danger fs-3 mb-3 text-center">MetaData Reconnaissance</Card.Title>
                          <Card.Text className="text-white small fst-italic text-center mb-3">
                            Gather comprehensive intelligence about each web application to identify high-value targets for bug bounty hunting.
                          </Card.Text>
                          
                          {/* Show alert if viewing data from cancelled scan */}
                          {mostRecentMetaDataScan && mostRecentMetaDataScan.status === 'cancelled' && (
                            <Alert variant="warning" className="small mb-3 py-2">
                              <i className="bi bi-info-circle me-2"></i>
                              <strong>Partial Data:</strong> This scan was cancelled. You can view the data collected before cancellation.
                            </Alert>
                          )}
                          
                          {/* MetaData Scan Progress Section */}
                          <div className="mb-3">
                            <div className="d-flex justify-content-between align-items-center mb-2">
                              <div className="d-flex flex-column">
                                <div className="d-flex align-items-center mb-1">
                                  <span className={`fw-bold text-${
                                    mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' ? 'danger' : 
                                    mostRecentMetaDataScanStatus === 'cancelling' ? 'warning' :
                                    mostRecentMetaDataScanStatus === 'success' ? 'success' : 
                                    mostRecentMetaDataScanStatus === 'cancelled' ? 'secondary' :
                                    mostRecentMetaDataScanStatus === 'error' || mostRecentMetaDataScanStatus === 'failed' ? 'danger' :
                                    'secondary'
                                  }`}>
                                    Status: {
                                      mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' ? 'Running' :
                                      mostRecentMetaDataScanStatus === 'cancelling' ? 'Cancelling' :
                                      mostRecentMetaDataScanStatus === 'success' ? 'Completed' :
                                      mostRecentMetaDataScanStatus === 'cancelled' ? 'Cancelled' :
                                      mostRecentMetaDataScanStatus === 'error' || mostRecentMetaDataScanStatus === 'failed' ? 'Failed' :
                                      'Ready'
                                    }
                                  </span>
                                  {(mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' || mostRecentMetaDataScanStatus === 'cancelling') && 
                                    <Spinner animation="border" size="sm" variant="danger" className="ms-2" />
                                  }
                                </div>
                                {mostRecentMetaDataScan && mostRecentMetaDataScan.created_at && (
                                  <div className="mb-1">
                                    <span className="text-white-50 small">Start Time: </span>
                                    <span className="text-white small">{new Date(mostRecentMetaDataScan.created_at).toLocaleTimeString()}</span>
                                  </div>
                                )}
                                {(mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' || mostRecentMetaDataScanStatus === 'cancelling') && mostRecentMetaDataScan && mostRecentMetaDataScan.created_at && (
                                  <div className="mb-1">
                                    <span className="text-white-50 small">Elapsed: </span>
                                    <span className="text-white small">{metaDataElapsedTime}</span>
                                  </div>
                                )}
                              </div>
                              <div className="text-end">
                                {mostRecentMetaDataScan && mostRecentMetaDataScan.execution_time && (
                                  <div className="text-white-50 small">
                                    Duration: {mostRecentMetaDataScan.execution_time}
                                  </div>
                                )}
                              </div>
                            </div>
                            
                            {/* Current Step and URL Display */}
                            {(mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' || mostRecentMetaDataScanStatus === 'cancelling') && (
                              <div className="mt-2 mb-2">
                                <div className="d-flex justify-content-between align-items-center">
                                  <div className="text-white-50 small">
                                    <span className={`text-${mostRecentMetaDataScanStatus === 'cancelling' ? 'warning' : 'danger'}`}>●</span>
                                    {mostRecentMetaDataScan && mostRecentMetaDataScan.current_step && (
                                      <span className="ms-2">
                                        {mostRecentMetaDataScan.current_step === 'initializing' ? 'Initializing scan...' :
                                         mostRecentMetaDataScan.current_step === 'screenshots' ? 'Capturing screenshots' :
                                         mostRecentMetaDataScan.current_step === 'katana' ? 'Web crawling with Katana' :
                                         mostRecentMetaDataScan.current_step === 'ssl' ? 'Analyzing SSL/TLS certificates' :
                                         mostRecentMetaDataScan.current_step === 'technology' ? 'Detecting technologies' :
                                         mostRecentMetaDataScan.current_step === 'ffuf' ? 'Directory fuzzing' :
                                         mostRecentMetaDataScan.current_step}
                                      </span>
                                    )}
                                  </div>
                                </div>
                                {mostRecentMetaDataScan && mostRecentMetaDataScan.current_url && (
                                  <div className="text-white-50 small mt-1" style={{ 
                                    overflow: 'hidden', 
                                    textOverflow: 'ellipsis',
                                    whiteSpace: 'nowrap'
                                  }}>
                                    <span className="text-secondary">↳</span> {mostRecentMetaDataScan.current_url}
                                  </div>
                                )}
                              </div>
                            )}
                            
                            {/* Progress Bar */}
                            {(mostRecentMetaDataScanStatus === 'running' || mostRecentMetaDataScanStatus === 'pending' || mostRecentMetaDataScanStatus === 'cancelling') && mostRecentMetaDataScan && (
                              <div className="mt-2">
                                <div className="d-flex justify-content-between mb-1">
                                  <span className="text-white-50 small">Overall Progress</span>
                                  <span className="text-white small">
                                    {mostRecentMetaDataScan.total_urls > 0 
                                      ? (() => {
                                          let config = null;
                                          try {
                                            config = mostRecentMetaDataScan.config ? JSON.parse(mostRecentMetaDataScan.config) : null;
                                          } catch (e) {
                                            config = null;
                                          }
                                          
                                          const enabledSteps = config?.steps || {
                                            screenshots: true,
                                            technology: true,
                                            ssl: true,
                                            katana: false,
                                            ffuf: false
                                          };
                                          
                                        const allStepWeights = {
                                          'initializing': 2,
                                          'screenshots': 25,
                                          'katana': 30,
                                          'technology': 15,
                                          'ssl': 20,
                                          'ffuf': 30
                                        };
                                        
                                        const activeSteps = Object.keys(enabledSteps).filter(key => enabledSteps[key] && allStepWeights[key]);
                                        const totalWeight = activeSteps.reduce((sum, step) => sum + allStepWeights[step], 0) + allStepWeights['initializing'];
                                        
                                        const normalizedWeights = {};
                                        normalizedWeights['initializing'] = (allStepWeights['initializing'] / totalWeight) * 95;
                                        activeSteps.forEach(step => {
                                          normalizedWeights[step] = (allStepWeights[step] / totalWeight) * 95;
                                        });
                                        
                                        const stepOrder = ['initializing', 'screenshots', 'katana', 'ssl', 'technology', 'ffuf'];
                                        const activeStepOrder = ['initializing'].concat(stepOrder.slice(1).filter(s => activeSteps.includes(s)));
                                        
                                        const completedStepsProgress = {};
                                        let accumulated = 0;
                                        activeStepOrder.forEach(step => {
                                          completedStepsProgress[step] = accumulated;
                                          accumulated += normalizedWeights[step];
                                        });
                                        
                                        const currentStep = mostRecentMetaDataScan.current_step || 'initializing';
                                        const baseProgress = completedStepsProgress[currentStep] || 0;
                                        const currentStepWeight = normalizedWeights[currentStep] || 0;
                                        const stepProgress = mostRecentMetaDataScan.processed_urls > 0 
                                          ? (mostRecentMetaDataScan.processed_urls / mostRecentMetaDataScan.total_urls) * currentStepWeight
                                          : 0;
                                        
                                        return Math.min(Math.round(baseProgress + stepProgress), 95);
                                        })()
                                      : 5}%
                                  </span>
                                </div>
                                <ProgressBar 
                                  now={mostRecentMetaDataScan.total_urls > 0 
                                    ? (() => {
                                        let config = null;
                                        try {
                                          config = mostRecentMetaDataScan.config ? JSON.parse(mostRecentMetaDataScan.config) : null;
                                        } catch (e) {
                                          config = null;
                                        }
                                        
                                        const enabledSteps = config?.steps || {
                                          screenshots: true,
                                          technology: true,
                                          ssl: true,
                                          katana: false,
                                          ffuf: false
                                        };
                                        
                                        const allStepWeights = {
                                          'initializing': 2,
                                          'screenshots': 25,
                                          'katana': 30,
                                          'technology': 15,
                                          'ssl': 20,
                                          'ffuf': 30
                                        };
                                        
                                        const activeSteps = Object.keys(enabledSteps).filter(key => enabledSteps[key] && allStepWeights[key]);
                                        const totalWeight = activeSteps.reduce((sum, step) => sum + allStepWeights[step], 0) + allStepWeights['initializing'];
                                        
                                        const normalizedWeights = {};
                                        normalizedWeights['initializing'] = (allStepWeights['initializing'] / totalWeight) * 95;
                                        activeSteps.forEach(step => {
                                          normalizedWeights[step] = (allStepWeights[step] / totalWeight) * 95;
                                        });
                                        
                                        const stepOrder = ['initializing', 'screenshots', 'katana', 'ssl', 'technology', 'ffuf'];
                                        const activeStepOrder = ['initializing'].concat(stepOrder.slice(1).filter(s => activeSteps.includes(s)));
                                        
                                        const completedStepsProgress = {};
                                        let accumulated = 0;
                                        activeStepOrder.forEach(step => {
                                          completedStepsProgress[step] = accumulated;
                                          accumulated += normalizedWeights[step];
                                        });
                                        
                                        const currentStep = mostRecentMetaDataScan.current_step || 'initializing';
                                        const baseProgress = completedStepsProgress[currentStep] || 0;
                                        const currentStepWeight = normalizedWeights[currentStep] || 0;
                                        const stepProgress = mostRecentMetaDataScan.processed_urls > 0 
                                          ? (mostRecentMetaDataScan.processed_urls / mostRecentMetaDataScan.total_urls) * currentStepWeight
                                          : 0;
                                        
                                        return Math.min(Math.round(baseProgress + stepProgress), 95);
                                      })()
                                    : 5}
                                  variant={mostRecentMetaDataScanStatus === 'cancelling' ? 'warning' : 'danger'}
                                  className="bg-dark" 
                                  style={{ height: '8px' }}
                                  animated={mostRecentMetaDataScanStatus !== 'cancelling'}
                                />
                              </div>
                            )}
                          </div>
                        </div>
                        
                        {/* Action Buttons */}
                        <div className="d-flex flex-column gap-3 w-100 mt-3">
                          <div className="d-flex justify-content-between gap-2">
                            <Button variant="outline-danger" className="flex-fill" onClick={handleOpenReconResultsModal}>Recon Results</Button>
                            <Button 
                              variant="outline-danger" 
                              className="flex-fill"
                              onClick={handleOpenConfigureMetaDataModal}
                              disabled={!mostRecentHttpxScan || 
                                      mostRecentHttpxScan.status !== "success" || 
                                      !httpxScans || 
                                      httpxScans.length === 0}
                            >
                              Configure
                            </Button>
                            <Button 
                              variant={(isMetaDataScanning || mostRecentMetaDataScanStatus === "pending" || mostRecentMetaDataScanStatus === "running" || mostRecentMetaDataScanStatus === "cancelling") ? "danger" : "outline-danger"}
                              className="flex-fill"
                              onClick={() => startMetaDataScan()}
                              disabled={
                                mostRecentMetaDataScanStatus === "cancelling" ? true :
                                (isMetaDataScanning || mostRecentMetaDataScanStatus === "pending" || mostRecentMetaDataScanStatus === "running") 
                                  ? false 
                                  : (!mostRecentHttpxScan || 
                                     mostRecentHttpxScan.status !== "success" || 
                                     !httpxScans || 
                                     httpxScans.length === 0)
                              }
                              style={{
                                cursor: (isMetaDataScanning || mostRecentMetaDataScanStatus === "pending" || mostRecentMetaDataScanStatus === "running") ? "pointer" : undefined
                              }}
                            >
                              <div className="btn-content">
                                {mostRecentMetaDataScanStatus === "cancelling" ? (
                                  <>
                                    <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                    <span style={{ marginLeft: '8px' }}>Cancelling...</span>
                                  </>
                                ) : (isMetaDataScanning || mostRecentMetaDataScanStatus === "pending" || mostRecentMetaDataScanStatus === "running") ? (
                                  <>
                                    <Spinner animation="border" size="sm" role="status" aria-hidden="true" />
                                    <span style={{ marginLeft: '8px' }}>Cancel Scan</span>
                                  </>
                                ) : 'Gather Metadata'}
                              </div>
                            </Button>
                            <Button 
                              variant="outline-danger" 
                              className="flex-fill"
                              onClick={handleOpenMetaDataModal}
                              disabled={!mostRecentMetaDataScan || 
                                      (mostRecentMetaDataScan.status !== "success" && 
                                       mostRecentMetaDataScan.status !== "cancelled")}
                            >
                              View Metadata
                            </Button>
                            <Button 
                              variant="outline-danger" 
                              className="flex-fill"
                              onClick={handleOpenROIReport}
                              disabled={!mostRecentMetaDataScan || 
                                      (mostRecentMetaDataScan.status !== "success" && 
                                       mostRecentMetaDataScan.status !== "cancelled")}
                            >
                              ROI Report
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                <h4 className="text-secondary mb-3 fs-5">Nuclei Scanning</h4>
                <HelpMeLearn section="wildcardNucleiScanning" />
                <Row className="mb-4">
                  <Col>
                  <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger fs-4 mb-3">
                          <a href="https://github.com/projectdiscovery/nuclei" className="text-danger text-decoration-none">
                            Nuclei Scanning
                          </a>
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic mb-4">
                          Scan your live web servers for vulnerabilities using Nuclei templates. Configure individual templates, categories, and advanced settings for targeted security testing.
                        </Card.Text>
                        <div className="text-danger mb-4">
                          <div className="row row-cols-2 row-cols-md-4 g-2">
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getWildcardNucleiSelectedTargetsCount()}</div>
                              <div className="text-muted small card-metric-label">Selected Targets</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getWildcardNucleiSelectedTemplatesCount()}</div>
                              <div className="text-muted small card-metric-label">Selected Templates</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getWildcardNucleiTotalFindings()}</div>
                              <div className="text-muted small card-metric-label">Total Findings</div>
                            </div>
                            <div className="col">
                              <div className="text-danger fw-bold fs-4">{getWildcardNucleiImpactfulFindings()}</div>
                              <div className="text-muted small card-metric-label">Impactful Findings</div>
                            </div>
                          </div>
                        </div>
                        <div className="d-flex justify-content-between mt-auto gap-2">
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenWildcardNucleiHistoryModal}>History</Button>
                          {/* Settings is the ENGINE flags (rate, concurrency, timeouts, retries).
                              Configure, next to it, is the existing targets-and-templates screen and is
                              untouched: two screens that both set templates is how a configuration comes
                              to contradict itself, so the registry deliberately owns neither here. */}
                          <Button variant="outline-danger" className="flex-fill" onClick={() => setWildcardConfigTool({ key: 'nuclei', name: 'Nuclei' })}>Settings</Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenWildcardNucleiConfigModal}>Configure</Button>
                          <Button 
                            variant="outline-danger" 
                            className="flex-fill"
                            disabled={isWildcardNucleiScanDisabled() || isWildcardNucleiScanning}
                            onClick={startWildcardNucleiScan}
                          >
                            {isWildcardNucleiScanning ? (
                              <Spinner animation="border" size="sm" />
                            ) : (
                              'Scan'
                            )}
                          </Button>
                          <Button variant="outline-danger" className="flex-fill" onClick={handleOpenWildcardNucleiResultsModal}>Results</Button>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>
              </div>
            )}
            {activeTarget.type === 'URL' && (
              <div className="mb-4">
                <h3 className="text-danger mb-3">URL</h3>
                <h4 className="text-secondary mb-3 fs-5">Starting Point</h4>
                <HelpMeLearn section="urlManualCrawling" />
                <Row className="mb-4">
                  <Col md={6}>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger mb-3">
                          Manual Crawling
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic">
                          Manually browse the application to discover authenticated areas, dynamic content, and endpoints that automated tools miss. Navigate as a real user to capture hidden functionality and attack surfaces.
                        </Card.Text>
                        {/* Liveness gets its own row above the counts: it is a status, not a number,
                            and it is heartbeat-derived so it reflects whether the extension is
                            genuinely recording right now. */}
                        <div className="text-center mt-2">
                          {manualCrawlConnected ? (
                            <div className="text-success">
                              <i className="bi bi-record-circle-fill me-2" style={{ fontSize: '0.8rem' }}></i>
                              <strong>Actively Recording Session</strong>
                            </div>
                          ) : (
                            <div className="text-muted">
                              <i className="bi bi-circle-fill me-2" style={{ fontSize: '0.6rem' }}></i>
                              No Active Recording
                            </div>
                          )}
                        </div>
                        <div className="mt-auto pt-3 mb-3">
                          <Row className="text-center align-items-center">
                            <Col>
                              <div className="text-danger fw-bold fs-4">{manualCrawlDirectCount}</div>
                              <div className="text-muted small card-metric-label">Direct Endpoints</div>
                            </Col>
                            <Col>
                              <div className="text-danger fw-bold fs-4">{manualCrawlAdjacentCount}</div>
                              <div className="text-muted small card-metric-label">Adjacent Endpoints</div>
                            </Col>
                            <Col>
                              <div className="text-danger fw-bold fs-4">{manualCrawlAdjacentHostCount}</div>
                              <div className="text-muted small card-metric-label">Adjacent Hosts</div>
                            </Col>
                            <Col>
                              <div className="text-danger fw-bold fs-4">{manualCrawlAuthHostCount}</div>
                              <div className="text-muted small card-metric-label">Auth Hosts</div>
                            </Col>
                          </Row>
                        </div>
                        <div className="card-actions">
                          <Row className="g-2">
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenExtensionInstallModal}
                              >
                                Install Extension
                              </Button>
                            </Col>
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenTargetUrl}
                                disabled={!activeTarget || !activeTarget.scope_target}
                              >
                                Crawl Target URL
                              </Button>
                            </Col>
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenManualCrawlResultsModal}
                              >
                                View Results
                              </Button>
                            </Col>
                          </Row>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                  <Col md={6}>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger mb-3">Routing & WAF Probe</Card.Title>
                        <Card.Text className="text-white small fst-italic">
                          Characterize how the target routes requests, handles volume, and blocks traffic, then apply the measured limits to every tool in the workflow.
                        </Card.Text>
                        {/* The blocker gets its own row above the counts, same as the recording
                            indicator on the crawl card: it is the one thing that makes every
                            number below it moot, so it must not be a badge tucked beside them. */}
                        <div className="text-center mt-2">
                          {isWAFProbeScanning ? (
                            <div className="text-muted">
                              <Spinner animation="border" size="sm" className="me-2" />
                              Probing the target
                            </div>
                          ) : wafProbeCard.topBlocker ? (
                            <div className="text-danger">
                              <i className="bi bi-exclamation-triangle-fill me-2" style={{ fontSize: '0.8rem' }}></i>
                              <strong>{wafProbeCard.topBlocker}</strong>
                            </div>
                          ) : wafProbeCard.state === 'ok' && wafProbeCard.blockers > 0 ? (
                            // Guards against the message and the count contradicting each other if
                            // a blocker is ever counted without surfacing a title.
                            <div className="text-danger">
                              <i className="bi bi-exclamation-triangle-fill me-2" style={{ fontSize: '0.8rem' }}></i>
                              <strong>{wafProbeCard.blockers} finding(s) will break your scans</strong>
                            </div>
                          ) : wafProbeCard.posture && WAF_POSTURE[wafProbeCard.posture] ? (
                            // The card promises to characterise how the target BLOCKS traffic, and
                            // until now it never showed the answer: posture was computed and thrown
                            // away. With no blocker to report this is the most useful line the probe
                            // produces, so it takes the same slot rather than a badge beside the
                            // numbers.
                            <div className={WAF_POSTURE[wafProbeCard.posture].className}>
                              <i className={`bi ${WAF_POSTURE[wafProbeCard.posture].icon} me-2`} style={{ fontSize: '0.8rem' }}></i>
                              <strong>{WAF_POSTURE[wafProbeCard.posture].text}</strong>
                            </div>
                          ) : (
                            <div className="text-muted">
                              <i className="bi bi-circle-fill me-2" style={{ fontSize: '0.6rem' }}></i>
                              Never probed
                            </div>
                          )}
                        </div>

                        {/* The other two things the description promises: how it ROUTES and how it
                            handles VOLUME. Each renders only once the probe has established it, so an
                            un-run card stays honest rather than showing reassuring defaults. */}
                        {wafProbeCard.state === 'ok' && (
                          <div className="text-center mt-2 d-flex flex-column gap-1">
                            {wafProbeCard.rateLimited !== null && (
                              <div className="text-muted" style={{ fontSize: '0.75rem' }}>
                                <i className="bi bi-speedometer2 me-2"></i>
                                {wafProbeCard.rateLimited
                                  ? 'Rate limiting observed under load'
                                  : 'No rate limiting observed under load'}
                                {wafProbeCard.concurrency
                                  ? ` · throughput plateaus at ${wafProbeCard.concurrency} concurrent`
                                  : ''}
                              </div>
                            )}
                            {wafProbeCard.hostRoutingText && (
                              <div className="text-muted" style={{ fontSize: '0.75rem' }}>
                                <i className="bi bi-diagram-3 me-2"></i>
                                {wafProbeCard.hostRoutingText}
                              </div>
                            )}
                          </div>
                        )}

                        <div className="mt-auto pt-3 mb-3">
                          <Row className="text-center align-items-start">
                            <Col>
                              {/* Intent, not history: how many endpoints the NEXT run will cover. */}
                              <div className={`fw-bold fs-4 ${(wafProbeCard.targetsInFlightRun || wafProbeTargetCount) ? 'text-danger' : 'text-secondary'}`}>
                                {wafProbeCard.targetsInFlightRun
                                  || (wafProbeTargetCount === null ? '-' : wafProbeTargetCount)}
                              </div>
                              <div className="text-muted small card-metric-label">Targets Configured</div>
                            </Col>
                            <Col>
                              <div className={`fw-bold fs-4 ${wafProbeCard.targetsScanned ? 'text-danger' : 'text-secondary'}`}>
                                {wafProbeCard.targetsScanned || '-'}
                              </div>
                              <div className="text-muted small card-metric-label">Targets Scanned</div>
                            </Col>
                            <Col title={wafProbeCard.rateNote || undefined}>
                              {/* Muted when the rate is not a measurement, so an assumed default
                                  cannot be mistaken for something the probe observed. The confidence
                                  wording moved off the card into this tooltip: the distinction between
                                  a measured rate and an assumed one still matters, it just no longer
                                  needs a permanent line. */}
                              <div className={`fw-bold fs-4 ${wafProbeCard.rateMeasured ? 'text-danger' : 'text-secondary'}`}>
                                {wafProbeCard.rate ? `${wafProbeCard.rate}` : '-'}
                              </div>
                              <div className="text-muted small card-metric-label">Recommended Req/s</div>
                            </Col>
                            <Col>
                              <div className={`fw-bold fs-4 ${wafProbeCard.blockers ? 'text-danger' : 'text-secondary'}`}>
                                {wafProbeCard.state === 'ok' ? wafProbeCard.blockers : '-'}
                              </div>
                              <div className="text-muted small card-metric-label">Blockers</div>
                              {wafProbeCard.blockers > 0 && (
                                <div className="text-muted" style={{ fontSize: '0.68rem' }}>
                                  will break scans
                                </div>
                              )}
                            </Col>
                          </Row>
                        </div>

                        <div className="card-actions">
                          {wafProbeRunError && (
                            <Alert variant="danger" className="py-1 px-2 mb-2"
                                   style={{ fontSize: '0.7rem' }}
                                   dismissible onClose={() => setWafProbeRunError('')}>
                              {wafProbeRunError}
                            </Alert>
                          )}
                          <div className="d-flex justify-content-center gap-2">
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={() => setShowWAFProbeConfigModal(true)}
                              disabled={!activeTarget || isWAFProbeScanning}
                            >
                              Configure
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={() => startWAFProbeScan()}
                              disabled={!activeTarget || isWAFProbeScanning}
                            >
                              <div className="btn-content">
                                {isWAFProbeScanning ? (
                                  <Spinner animation="border" size="sm" />
                                ) : (
                                  'Scan'
                                )}
                              </div>
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={handleOpenWAFProbeResultsModal}
                              // Any scan with a result is worth opening, not just the newest. In a
                              // multi-endpoint run the newest scan is the LAST endpoint, which sits
                              // pending while the earlier ones finish; keying off it alone disabled
                              // this button for most of a run that already had results to show.
                              disabled={!wafProbeScans.some((s) => s?.result)}
                            >
                              Results
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                {/* Its own row, directly under Starting Point. It was a third card up there and one
                    button; it is five now, and squeezing them into a third of a row would have made
                    Detect Flows - the only one of the five that SENDS TRAFFIC TO THE TARGET - a
                    cramped button indistinguishable from the four that only read what is already
                    recorded or decide what a later run is allowed to do. Full width also lets the
                    description carry that warning. */}
                <h4 className="text-secondary mb-3 fs-5 mt-4">HTTP Request Flows</h4>
                <HelpMeLearn section="urlHttpRequestFlows" />
                <Row className="mb-4">
                  <Col md={12}>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger mb-3">
                          Request Flow Replay
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic">
                          Every request the crawl recorded, and what you can do with it. Send one back to the target byte for byte, editing it first if you want to. Open the whole flow it belonged to: the navigation, the redirects it followed and the requests the page issued, drawn as one graph you can click through. Chain requests into a flow of your own, passing values from one response into the next. Or go and find the routing the crawl never walked, by sending for it, with whichever verbs you choose - a dry run is there when you want to see what would go out first, and nothing you have excluded or marked out of scope is ever touched.
                        </Card.Text>
                        {/* Metrics and buttons in one bottom-pinned block, the same shape the
                            Consolidate Attack Vectors card uses, so the label row sits the same
                            distance above the buttons here as it does on every other card. */}
                        <div className="mt-auto">
                          {/* Four numbers, one per piece of work the buttons below do, so the card
                              says WHERE the work is instead of making the operator open five modals
                              to find out. The metrics keep the order the work happens in - Configure
                              governs ENDPOINTS, Detect Flows produces FLOWS, the builder holds BUILT
                              FLOWS, the repeater holds VERSIONS - even though Replay Requests now
                              leads the button row as the workbench they all feed.

                              A count that could not be read shows n/a, not 0. See FlowCardMetric. */}
                          <Row className="text-center align-items-start mb-3">
                            {/* The headline is what a run would SEND to, not what is selected.
                                Selected is the total minus your own deselections and ignores every
                                rail, so on a target whose corpus is mostly third-party hosts it
                                reads as the whole corpus above a button that would touch a
                                fortieth of it. The second line carries the total, and the third
                                says what the difference is made of. */}
                            <FlowCardMetric
                              metric={flowCardMetrics?.endpoints}
                              label="Endpoints"
                              title="What Detect Flows would send to. Configure changes the selection; scope and your exclusions do the rest."
                              sub={flowCardMetrics?.endpoints?.parts
                                ? `of ${(flowCardMetrics.endpoints.parts.total || 0).toLocaleString()} discovered`
                                : null}
                              sub2={(() => {
                                const p = flowCardMetrics?.endpoints?.parts;
                                if (!p) return null;
                                const held = [
                                  p.deselected ? `${p.deselected.toLocaleString()} deselected` : '',
                                  p.out_of_scope ? `${p.out_of_scope.toLocaleString()} out of scope` : '',
                                  p.excluded ? `${p.excluded.toLocaleString()} excluded` : '',
                                ].filter(Boolean);
                                return held.length ? held.join(', ') : null;
                              })()}
                            />
                            <FlowCardMetric
                              metric={flowCardMetrics?.flows}
                              label="Flows"
                              title="Reconstructed from the captures this target has recorded."
                              // The split is the point: a flow the active scanner found is a route
                              // nobody browsed, and one found by both is the crawl and the scanner
                              // agreeing. Shown only once active detection has produced something,
                              // because "120 passive" on a target that has never run it is noise.
                              sub={flowCardMetrics?.flows?.parts
                                && (flowCardMetrics.flows.parts.active || flowCardMetrics.flows.parts.both)
                                ? `${flowCardMetrics.flows.parts.active || 0} active, ${flowCardMetrics.flows.parts.both || 0} both`
                                : null}
                            />
                            <FlowCardMetric
                              metric={flowCardMetrics?.built_flows}
                              label="Built Flows"
                              title="Assembled by hand in the Request Flow Builder."
                              // A built flow with no steps replays nothing, so the step count is what
                              // says whether the flow is finished.
                              sub={flowCardMetrics?.built_flows?.parts
                                ? `${(flowCardMetrics.built_flows.parts.steps || 0).toLocaleString()} steps`
                                : null}
                            />
                            <FlowCardMetric
                              metric={flowCardMetrics?.versions}
                              label="Edits"
                              title="Saved edits of recorded requests in the repeater. The recordings themselves are variants, opened from the sitemap."
                              // The headline is edits the operator made, not the materialised
                              // originals that opening a request creates on its own. The saved total
                              // (edits plus those originals) is the second line.
                              sub={flowCardMetrics?.versions?.parts
                                ? `of ${(flowCardMetrics.versions.parts.total || 0).toLocaleString()} saved`
                                : null}
                            />
                          </Row>
                          {/* Detect Flows run status sits ABOVE the buttons, in a FIXED-HEIGHT slot that
                              is always present. Reserving the space means the card is the same height
                              whether or not a run is going, so starting Detect Flows never makes the card
                              jump taller. Empty (idle) it is invisible but still holds its height. */}
                          <div
                            className="mb-2 d-flex flex-column justify-content-center"
                            style={{ minHeight: '40px' }}
                          >
                            {detectRun && renderDetectRunStatus()}
                          </div>
                          <Row className="g-2">
                            {/* Replay Requests sits first: it is the workbench the rest of the card
                                feeds into. Every other button exists to put a request in front of it -
                                Configure decides what may be sent, Detect Flows and the builder
                                assemble flows, Request Flows is where a flow hands one over - so the
                                repeater leads and the tools that feed it follow. */}
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenReplayRequestsModal}
                                disabled={!activeTarget}
                              >
                                Replay Requests
                              </Button>
                            </Col>
                            {/* Configure is the screen that decides what Detect Flows may touch and
                                what every request it sends carries. Nothing behind this button sends
                                a request. */}
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenFlowConfigureModal}
                                disabled={!activeTarget}
                              >
                                Configure
                              </Button>
                            </Col>
                            {/* Detect Flows no longer opens a modal: it RUNS, on the config saved in
                                Configure, and the progress bar above the buttons reports it. Disabled
                                while a run is live so it cannot be double-started; the server also
                                refuses a second concurrent run. */}
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleRunDetectFlows}
                                disabled={!activeTarget || detectRunLive}
                                title="Send for the routing the crawl never walked, using the verbs and guards saved in Configure. Configure it first if you have not."
                              >
                                {detectRunLive
                                  ? <><Spinner as="span" animation="border" size="sm" className="me-2" />Detecting</>
                                  : 'Detect Flows'}
                              </Button>
                            </Col>
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenRequestFlowBuilderModal}
                                disabled={!activeTarget}
                              >
                                Request Flow Builder
                              </Button>
                            </Col>
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenRequestFlowsModal}
                                disabled={!activeTarget}
                              >
                                Request Flows
                              </Button>
                            </Col>
                          </Row>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                <h4 className="text-secondary mb-3 fs-5 mt-4">Authentication</h4>
                <HelpMeLearn section="urlAuthentication" />
                <Row className="mb-4">
                  <Col md={12}>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger mb-3">
                          Authentication
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic">
                          Record a real authentication against the target with the browser extension, or write the requests out by hand, then keep the session tokens those flows produce. Link a token to the login flow that issues it and the framework can re-mint it when the session dies instead of quietly testing a login wall; for a session with no replayable flow, refresh it by pasting a fresh value.
                        </Card.Text>
                        <Row className="g-3 justify-content-center mt-1 mb-2">
                          <Col xs={6} md={2}>
                            <div className="fs-3 fw-bold text-danger">{authFlowCounts.total ?? 0}</div>
                            <div className="text-white small pb-4">Auth Flows</div>
                          </Col>
                          <Col xs={6} md={2}>
                            <div className="fs-3 fw-bold text-danger">{authFlowCounts.recorded ?? 0}</div>
                            <div className="text-white small pb-4">Recorded</div>
                          </Col>
                          <Col xs={6} md={2}>
                            <div className="fs-3 fw-bold text-danger">{sessionTokenCounts.total ?? 0}</div>
                            <div className="text-white small pb-4">Session Tokens</div>
                          </Col>
                          <Col xs={6} md={2}>
                            {/* Active is the number that matters: it is what the other tools will
                                actually send. But an active token the operator validated as expired is
                                still switched on, so a bare count reads as healthy when it is not.
                                When every active token is dead the number goes grey and a red line
                                says so; a mix stays accented with the expired tally beneath it. */}
                            <div className={`fs-3 fw-bold ${
                              (sessionTokenCounts.active ?? 0) === 0
                                ? 'text-secondary'
                                : (sessionTokenCounts.expired ?? 0) >= (sessionTokenCounts.active ?? 0)
                                  ? 'text-secondary'
                                  : 'text-danger'}`}>
                              {sessionTokenCounts.active ?? 0}
                            </div>
                            <div className="text-white small">Active</div>
                            {(sessionTokenCounts.expired ?? 0) > 0 ? (
                              <div className="text-danger pb-4" style={{ fontSize: '0.7rem' }}>
                                {(sessionTokenCounts.expired ?? 0) >= (sessionTokenCounts.active ?? 0)
                                  ? 'all expired – refresh'
                                  : `${sessionTokenCounts.expired} expired`}
                              </div>
                            ) : (
                              <div className="pb-4" style={{ fontSize: '0.7rem' }}>&nbsp;</div>
                            )}
                          </Col>
                          <Col xs={12} md={3}>
                            {/* HOW LONG THE SESSION LASTS, which is the number that decides whether
                                a scan finishes authenticated. A measured lifetime is large and in the
                                card's accent colour like every other metric here; an unmeasured one is
                                smaller, grey and spelled UNKNOWN, because a dash, a blank or a zero in
                                this position reads as "no expiry" and that is the opposite of the
                                truth. Where several credentials disagree the tile shows the one that
                                governs the scan and the line beneath says so. */}
                            <div
                              className={sessionTtl.known
                                ? 'fs-3 fw-bold text-danger'
                                : 'fs-5 fw-bold text-secondary'}
                              title={sessionTtl.explain || ''}
                            >
                              {sessionTtl.value}
                            </div>
                            <div className="text-white small">Session TTL</div>
                            <div className="text-white-50 pb-4" style={{ fontSize: '0.7rem' }}>
                              {sessionTtl.detail || ''}
                            </div>
                          </Col>
                        </Row>
                        <div className="mt-auto">
                          <Row className="g-2">
                            <Col>
                              <Button variant="outline-danger" className="w-100"
                                      onClick={handleOpenRecordAuthFlowsModal} disabled={!activeTarget}>
                                Record Auth Flows
                              </Button>
                            </Col>
                            <Col>
                              <Button variant="outline-danger" className="w-100"
                                      onClick={handleOpenManualAuthFlowModal} disabled={!activeTarget}>
                                Manual Auth Flows
                              </Button>
                            </Col>
                            <Col>
                              <Button variant="outline-danger" className="w-100"
                                      onClick={handleOpenManageSessionsModal} disabled={!activeTarget}>
                                Manage Sessions
                              </Button>
                            </Col>
                            <Col>
                              {/* Between Manage Sessions and Refresh Session because that is the
                                  order the work happens in: define the credential, find out what it
                                  is and how long it lives, then renew it when it dies. */}
                              <Button variant="outline-danger" className="w-100"
                                      onClick={handleOpenSessionInvestigateModal} disabled={!activeTarget}>
                                Investigate
                              </Button>
                            </Col>
                            <Col>
                              <Button variant="outline-danger" className="w-100"
                                      onClick={handleOpenRefreshSessionModal} disabled={!activeTarget}>
                                Refresh Session
                              </Button>
                            </Col>
                          </Row>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                <h4 className="text-secondary mb-3 fs-5 mt-4">Authorization</h4>
                <HelpMeLearn section="urlAuthorization" />
                <Row className="mb-4">
                  <Col md={12}>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger mb-3">
                          Authorization
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic">
                          Model how this application decides who may do what, so later testing knows what should have been refused. Identity patterns record how the server works out who is asking and how much of that the caller controls; the three access-control sections record the rules the application claims to enforce.
                        </Card.Text>
                        <Row className="g-3 justify-content-center mt-1 mb-2">
                          <Col xs={6} md={3}>
                            {/* Parameter-based identity is the count that matters here: it is the
                                one where the caller controls the id outright, so it is where IDOR
                                testing actually starts. */}
                            <div className="fs-3 fw-bold text-danger">{authzCounts.parameter ?? 0}</div>
                            <div className="text-white small pb-4">Attacker-Controlled IDs</div>
                          </Col>
                          <Col xs={6} md={3}>
                            <div className="fs-3 fw-bold text-danger">{authzCounts.patterns ?? 0}</div>
                            <div className="text-white small pb-4">Identity Patterns</div>
                          </Col>
                          <Col xs={6} md={3}>
                            <div className="fs-3 fw-bold text-danger">{authzCounts.rules ?? 0}</div>
                            <div className="text-white small pb-4">Access Rules Modelled</div>
                          </Col>
                          <Col xs={6} md={3}>
                            {/* Forbidden cells are the only ones whose violation is automatically a
                                finding, so they get their own number. */}
                            <div className="fs-3 fw-bold text-danger">{authzCounts.forbidden ?? 0}</div>
                            <div className="text-white small pb-4">Forbidden Actions</div>
                          </Col>
                        </Row>
                        <div className="mt-auto">
                          <Row className="g-2">
                            <Col>
                              <Button variant="outline-danger" className="w-100"
                                      onClick={handleOpenClientIdentityModal} disabled={!activeTarget}>
                                Client Identity Patterns
                              </Button>
                            </Col>
                            <Col>
                              <Button variant="outline-danger" className="w-100"
                                      onClick={handleOpenPolicyAccessModal} disabled={!activeTarget}>
                                Policy-Based Access Controls
                              </Button>
                            </Col>
                            <Col>
                              <Button variant="outline-danger" className="w-100"
                                      onClick={handleOpenRoleAccessModal} disabled={!activeTarget}>
                                Role-Based Access Controls
                              </Button>
                            </Col>
                            <Col>
                              <Button variant="outline-danger" className="w-100"
                                      onClick={handleOpenDiscretionaryAccessModal} disabled={!activeTarget}>
                                Discretionary Access Controls
                              </Button>
                            </Col>
                          </Row>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                {/* Split in two because the two halves cost completely different things. Nothing
                    in the first row crawls the application: Waybackurls and GAU read public
                    archives, and LinkFinder reads JavaScript that has already been fetched. The
                    second row walks the live target and has to be paced by what the probe measured. */}
                <h4 className="text-secondary mb-3 fs-5 mt-4">Archive &amp; JavaScript Mining</h4>
                <HelpMeLearn section="urlDiscovery" />
                <Row className="mb-4">
                  {[
                    {
                      name: 'Waybackurls',
                      link: 'https://github.com/tomnomnom/waybackurls',
                      description: 'Fetch every URL the Wayback Machine knows about. Configure which hosts it asks about: by default the direct host and every in-scope adjacent host, queried one at a time. Queries the archive, never the target.',
                      isActive: true,
                      status: mostRecentWaybackURLsScanStatus,
                      isScanning: isWaybackURLsScanning,
                      onScan: startWaybackURLsScan,
                      onResults: handleOpenWaybackURLsResultsModal,
                      onConfig: () => setCrawlerConfigTool('waybackurls'),
                      secondaryLabel: 'Scan Targets',
                      secondaryCount: (archiveHostCounts.waybackurls
                        ? `${archiveHostCounts.waybackurls.selected} / ${archiveHostCounts.waybackurls.total}`
                        : '-'),
                      resultCount: toolEndpointCounts['waybackurls']?.total ?? 0,
                      resultLabel: 'Endpoints'
                    },
                    {
                      name: 'LinkFinder',
                      link: 'https://github.com/GerbenJavado/LinkFinder',
                      description: 'Reads crawled JS files',
                      isActive: true,
                      status: mostRecentLinkFinderURLScanStatus,
                      isScanning: isLinkFinderURLScanning,
                      onScan: startLinkFinderURLScan,
                      onResults: handleOpenLinkFinderURLResultsModal,
                      onConfig: () => setCrawlerConfigTool('linkfinder'),
                      secondaryLabel: 'JS Files',
                      // scanned / available, not available alone. LinkFinder reads discovered
                      // JavaScript by default but stops at maxJsFiles and never says so, so the
                      // ratio is the only place the truncation shows.
                      secondaryCount: (linkFinderJS
                        ? `${linkFinderJS.scanned} / ${linkFinderJS.available}`
                        : '-'),
                      resultCount: toolEndpointCounts['linkfinder']?.total ?? 0,
                      resultLabel: 'Endpoints'
                    },
                    {
                      name: 'GAU',
                      link: 'https://github.com/lc/gau',
                      description: 'Get All URLs - Fetch known URLs from AlienVault\'s OTX, Wayback Machine, and Common Crawl. Queries archives, never the target.',
                      isActive: true,
                      status: mostRecentGAUURLScanStatus,
                      isScanning: isGAUURLScanning,
                      onScan: startGAUURLScan,
                      onResults: handleOpenGAUURLResultsModal,
                      onConfig: () => setCrawlerConfigTool('gau'),
                      secondaryLabel: 'Scan Targets',
                      secondaryCount: (archiveHostCounts.gau
                        ? `${archiveHostCounts.gau.selected} / ${archiveHostCounts.gau.total}`
                        : '-'),
                      resultCount: toolEndpointCounts['gau']?.total ?? 0,
                      resultLabel: 'Endpoints'
                    }
                  ].map((tool) => (
                    <URLToolCard key={tool.name} tool={tool} />
                  ))}
                </Row>

                <h4 className="text-secondary mb-3 fs-5 mt-4">Live Target Crawling</h4>
                <HelpMeLearn section="urlDiscovery" />
                <Row className="mb-4">
                  {[
                    {
                      name: 'Katana',
                      link: 'https://github.com/projectdiscovery/katana',
                      description: 'A next-generation crawling and spidering framework for discovering URLs and endpoints. Every request hits the target, so pace it with the probe.',
                      isActive: true,
                      status: mostRecentKatanaURLScanStatus,
                      isScanning: isKatanaURLScanning,
                      onScan: startKatanaURLScan,
                      onResults: handleOpenKatanaURLResultsModal,
                      onConfig: () => setCrawlerConfigTool('katana'),
                      secondaryLabel: 'Scan Targets',
                      secondaryCount: (archiveHostCounts.katana
                        ? `${archiveHostCounts.katana.selected} / ${archiveHostCounts.katana.total}`
                        : '-'),
                      resultCount: toolEndpointCounts['katana']?.total ?? 0,
                      resultLabel: 'Endpoints'
                    },
                    {
                      name: 'GoSpider',
                      link: 'https://github.com/jaeles-project/gospider',
                      description: 'Fast Go-based web crawler for large-scale link enumeration with concurrent crawling and third-party source integration.',
                      isActive: true,
                      status: mostRecentGoSpiderURLScanStatus,
                      isScanning: isGoSpiderURLScanning,
                      onScan: startGoSpiderURLScan,
                      onResults: handleOpenGoSpiderURLResultsModal,
                      onConfig: () => setCrawlerConfigTool('gospider'),
                      secondaryLabel: 'Scan Targets',
                      secondaryCount: (archiveHostCounts.gospider
                        ? `${archiveHostCounts.gospider.selected} / ${archiveHostCounts.gospider.total}`
                        : '-'),
                      resultCount: toolEndpointCounts['gospider']?.total ?? 0,
                      resultLabel: 'Endpoints'
                    }
                  ].map((tool) => (
                    <URLToolCard key={tool.name} tool={tool} />
                  ))}
                </Row>

                <h4 className="text-secondary mb-3 fs-5 mt-4">Target URL Endpoints</h4>
                <HelpMeLearn section="urlTargetEndpoints" />
                <Row className="mb-4">
                  <Col md={12}>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger mb-3">
                          Consolidate Endpoints
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic">
                          Fold everything the crawlers, the archives and the manual crawl found into one list of unique endpoint and verb combinations. Investigate then runs both halves as one scan: it validates each endpoint against a control taken from its own directory to separate real pages from the target's catch-all, then gathers detail on everything validation did not rule out.
                        </Card.Text>

                        {/* A refusal to run is the most useful thing this workflow says. It belongs
                            on the card, not in the console. */}
                        {endpointWorkflowError && (
                          <Alert variant="warning" className="py-2 small text-start mb-2"
                                 dismissible onClose={() => setEndpointWorkflowError('')}>
                            {endpointWorkflowError}
                          </Alert>
                        )}

                        {/* Metrics and buttons in one bottom-pinned block, the same shape the
                            Consolidate Attack Vectors card uses, so the label row sits the same
                            distance above the buttons and the buttons wrap as a responsive grid
                            rather than cramming into a single flex row at narrow widths. */}
                        <div className="mt-auto">
                          <Row className="text-center align-items-center mb-3">
                            <Col>
                              <div className={`fw-bold fs-4 ${consolidatedEndpointCount > 0 ? 'text-danger' : 'text-secondary'}`}>
                                {consolidatedEndpointCount}
                              </div>
                              <div className="text-muted small card-metric-label">Endpoints</div>
                            </Col>
                            <Col>
                              <div className="text-danger fw-bold fs-4">
                                {verdictCount('valid')}
                              </div>
                              <div className="text-muted small card-metric-label">Valid</div>
                            </Col>
                            <Col>
                              <div className="text-secondary fw-bold fs-4">
                                {verdictCount('unverified')}
                              </div>
                              <div className="text-muted small card-metric-label">Unverified</div>
                            </Col>
                            <Col>
                              <div className="text-secondary fw-bold fs-4">
                                {verdictCount('ruled_out')}
                              </div>
                              <div className="text-muted small card-metric-label">Ruled Out</div>
                            </Col>
                          </Row>

                          {/* A running scan reports through a progress bar with a cancel link, the same
                              way the other scan cards do: the Investigate button only shows it is busy,
                              the bar and its label carry the phase and the count, and cancel is a link
                              rather than a separate button. */}
                          {isEndpointScanRunning && (
                            <div className="mb-3">
                              <div className="d-flex justify-content-between align-items-center mb-1">
                                <span className="text-white-50 small">
                                  {endpointScanProgress?.label || 'Starting...'}
                                </span>
                                <Button variant="link"
                                  className="p-0 text-danger small align-baseline"
                                  onClick={handleCancelEndpointScan}>
                                  cancel
                                </Button>
                              </div>
                              <ProgressBar
                                now={endpointScanProgress?.measured ? endpointScanProgress.pct : 8}
                                variant="danger"
                                className="bg-dark"
                                style={{ height: '8px' }}
                                animated
                              />
                            </div>
                          )}

                          <Row className="g-2">
                            {/* Consolidate first: it folds the crawl/archive/manual lists into unique
                                endpoints and sends zero HTTP, so it is the natural first step. */}
                            <Col xs={6} md={4} xxl>
                              <Button variant="outline-danger" className="w-100"
                                onClick={handleConsolidateEndpoints}
                                disabled={!activeTarget || isConsolidatingEndpoints || isEndpointScanRunning}>
                                <div className="btn-content">
                                  {isConsolidatingEndpoints
                                    ? <Spinner animation="border" size="sm" />
                                    : 'Consolidate'}
                                </div>
                              </Button>
                            </Col>
                            {/* One button for both phases. Validate cannot be run out of order or
                                skipped, because investigating an unvalidated target profiles its
                                catch-all page once per endpoint and reports it as findings. */}
                            <Col xs={6} md={4} xxl>
                              <Button variant="outline-danger" className="w-100"
                                onClick={() => handleInvestigateEndpoints()}
                                disabled={!activeTarget || isEndpointScanRunning || isConsolidatingEndpoints || consolidatedEndpointCount === 0}>
                                <div className="btn-content">
                                  {isEndpointScanRunning
                                    ? <Spinner animation="border" size="sm" />
                                    : 'Investigate'}
                                </div>
                              </Button>
                            </Col>
                            <Col xs={6} md={4} xxl>
                              <Button variant="outline-danger" className="w-100"
                                onClick={handleOpenEndpointScanResultsModal}
                                disabled={!activeTarget || !endpointScanRun}>
                                <div className="btn-content">Results</div>
                              </Button>
                            </Col>
                            <Col xs={6} md={4} xxl>
                              <Button variant="outline-danger" className="w-100"
                                onClick={handleOpenManageEndpointsModal}
                                disabled={!activeTarget}>
                                <div className="btn-content">Manage Endpoints</div>
                              </Button>
                            </Col>
                          </Row>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                {/* Both sections guess at input the app never advertised. They are split by HOW they
                    guess, because that decides what a run costs and what its output means.

                    Chunking sends a batch of candidate names at once and bisects the batch when the
                    response changes, so it finds parameters in a number of requests closer to the log
                    of the wordlist than to its length. Brute force sends one request per word. */}
                <h4 className="text-secondary mb-3 fs-5 mt-4">Hidden Attack Vector Fuzzing - Chunking</h4>
                <HelpMeLearn section="urlHiddenAttackVectorFuzzingChunking" />
                <Row className="mb-4">
                  <Col md={6}>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '250px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger mb-3">
                          <a href="https://github.com/s0md3v/Arjun" className="text-danger text-decoration-none" target="_blank" rel="noopener noreferrer">
                            Arjun
                          </a>
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic">
                          Brute-forces hidden HTTP parameters (GET/POST/JSON/XML) using a large built-in wordlist. Fast and accurate.
                        </Card.Text>
                        <div className="mt-auto pt-3 mb-3">
                          <Row className="text-center align-items-center">
                            <Col>
                              <div className="text-danger fw-bold fs-4">
                                {paramTargetCounts.arjun
                                  ? `${paramTargetCounts.arjun.enabled}/${paramTargetCounts.arjun.total}`
                                  : '-'}
                              </div>
                              <div className="text-muted small card-metric-label">Targets Enabled</div>
                            </Col>
                            <Col>
                              <div className="text-danger fw-bold fs-4">
                                {mostRecentArjunScan?.parameters_found || 0}
                              </div>
                              <div className="text-muted small card-metric-label">Parameters Found</div>
                            </Col>
                          </Row>
                        </div>
                        <div className="card-actions">
                          {/* Config, Scan, Results: the order the operator actually works in. */}
                          <div className="d-flex justify-content-center gap-2">
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={handleOpenArjunConfigModal}
                              disabled={!activeTarget}
                            >
                              Config
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={startArjunScan}
                              disabled={!activeTarget || isArjunScanning}
                            >
                              <div className="btn-content">
                                {isArjunScanning ? (
                                  <><Spinner animation="border" size="sm" className="me-2" />
                                    {paramScanProgressLabel(mostRecentArjunScan)}</>
                                ) : (
                                  'Scan'
                                )}
                              </div>
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={handleOpenArjunResultsModal}
                              disabled={!activeTarget || mostRecentArjunScanStatus !== 'success'}
                            >
                              Results
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>

                  {/* x8 sits beside Arjun rather than with FFUF: both ask "does this endpoint read a
                      parameter it never advertised", and both answer it a batch at a time. x8 differs
                      in WHERE it injects, not in how it searches. */}
                  <Col md={6}>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '250px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger mb-3">
                          <a href="https://github.com/Sh1Yo/x8" className="text-danger text-decoration-none" target="_blank" rel="noopener noreferrer">
                            x8
                          </a>
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic">
                          Rust parameter fuzzer that injects candidates into the query, body, headers or cookies, learns the target's normal response variation, then bisects a batch to find which parameter caused a difference.
                        </Card.Text>
                        <div className="mt-auto pt-3 mb-3">
                          <Row className="text-center align-items-center">
                            <Col>
                              {/* While a run is going this becomes the endpoint counter: a pass covers
                                  up to four injection places and takes as long as it takes, so it is
                                  the difference between "working" and "hung" from the operator's
                                  side. */}
                              {/* Targets Enabled means the same thing whether or not a scan is
                                  running: how many endpoints this tool is configured to cover. It
                                  used to be replaced mid-scan by a progress count, so the one
                                  number that answers "what will this scan do" disappeared exactly
                                  when it was being done, and a metric changing its own label is
                                  read as the number changing meaning. Progress now lives on the
                                  Scan button instead, where the spinner already says "running". */}
                              <div className="text-danger fw-bold fs-4">
                                {paramTargetCounts.x8
                                  ? `${paramTargetCounts.x8.enabled}/${paramTargetCounts.x8.total}`
                                  : '-'}
                              </div>
                              <div className="text-muted small card-metric-label">Targets Enabled</div>
                            </Col>
                            <Col>
                              <div className="text-danger fw-bold fs-4">
                                {mostRecentX8Scan?.parameters_found || 0}
                              </div>
                              <div className="text-muted small card-metric-label">Parameters Found</div>
                            </Col>
                          </Row>
                          {!isX8Scanning && mostRecentX8ScanStatus === 'partial' && (
                            <div className="text-danger small text-center mt-2">
                              Some passes failed
                            </div>
                          )}

                        </div>
                        <div className="card-actions">
                          <div className="d-flex justify-content-center gap-2">
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={handleOpenX8ConfigModal}
                              disabled={!activeTarget}
                            >
                              Config
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={startX8Scan}
                              disabled={!activeTarget || isX8Scanning}
                            >
                              <div className="btn-content">
                                {isX8Scanning ? (
                                  <><Spinner animation="border" size="sm" className="me-2" />
                                    {paramScanProgressLabel(mostRecentX8Scan)}</>
                                ) : (
                                  'Scan'
                                )}
                              </div>
                            </Button>
                            {/* 'partial' counts: it means one pass failed and the others produced
                                real findings, so gating on 'success' alone made those findings
                                unreachable. 'error' is also allowed through, because the modal is
                                where the failure reason is shown. */}
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={handleOpenX8ResultsModal}
                              disabled={!activeTarget || !mostRecentX8Scan ||
                                mostRecentX8ScanStatus === 'pending' ||
                                mostRecentX8ScanStatus === 'running'}
                            >
                              Results
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                {/* FFUF is on its own because it is the only tool here that spends one request per
                    word. That is what makes its settings and its wordlist worth a screen of their
                    own: the difference between a good filter and none is thousands of requests and a
                    result set nobody can read. */}
                <h4 className="text-secondary mb-3 fs-5 mt-4">Hidden Attack Vector Fuzzing - Brute Force</h4>
                <HelpMeLearn section="urlHiddenAttackVectorFuzzingBruteForce" />
                <Row className="mb-4">
                  <Col md={12}>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '250px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger mb-3">
                          <a href="https://github.com/ffuf/ffuf" className="text-danger text-decoration-none" target="_blank" rel="noopener noreferrer">
                            FFUF
                          </a>
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic">
                          Fast web fuzzer written in Go. Brute force endpoints, parameters, directories, and more with custom wordlists and extensive filtering options.
                        </Card.Text>
                        <div className="mt-auto pt-3 mb-3">
                          <Row className="text-center align-items-center">
                            <Col>
                              <div className="text-danger fw-bold fs-4">
                                {ffufFlowSteps.total > 0
                                  ? `${ffufFlowSteps.enabled}/${ffufFlowSteps.total}`
                                  : '-'}
                              </div>
                              <div className="text-muted small card-metric-label">Scans Enabled</div>
                            </Col>
                            <Col>
                              <div className="text-danger fw-bold fs-4">
                                {ffufNotableCount === null ? (ffufFindingCount ?? 0) : ffufNotableCount}
                              </div>
                              <div className="text-muted small card-metric-label">
                                {ffufNotableCount !== null && ffufNotableCount !== ffufFindingCount
                                  ? `Worth Review (${ffufFindingCount} stored)`
                                  : 'Findings'}
                              </div>
                            </Col>
                          </Row>

                          {/* What the flow is doing, while it does it. A spinner on the button said
                              only "something is happening", which on a flow of nine rounds against
                              several hosts, each of which can take many minutes, is the same as
                              saying nothing. */}
                          {isFFUFRunning && (
                            <div className="mt-3">
                              <div className="d-flex justify-content-between align-items-baseline">
                                <span className="text-white small">
                                  {ffufRun?.steps_total
                                    ? `Scan ${Math.min((ffufRun.steps_done || 0) + 1, ffufRun.steps_total)} of ${ffufRun.steps_total}`
                                    : 'Starting'}
                                </span>
                                <span className="text-white-50" style={{ fontSize: '0.75rem' }}>
                                  {ffufRun?.findings_new > 0 ? `${ffufRun.findings_new} new` : ''}
                                </span>
                              </div>
                              {ffufRun?.current_step && (
                                <div className="text-white-50 text-truncate"
                                  style={{ fontSize: '0.72rem' }}
                                  title={`${ffufRun.current_step.name} on ${ffufRun.current_step.host}`}>
                                  {ffufRun.current_step.name || 'unnamed step'}
                                  {ffufRun.current_step.host ? ` on ${ffufRun.current_step.host}` : ''}
                                </div>
                              )}
                              <div className="progress mt-1" style={{ height: '4px' }}>
                                <div className="progress-bar bg-danger"
                                  style={{
                                    width: `${ffufRun?.steps_total
                                      ? Math.round(((ffufRun.steps_done || 0) / ffufRun.steps_total) * 100)
                                      : 0}%`,
                                  }} />
                              </div>
                            </div>
                          )}

                          {/* A run that refused steps, or ended badly, said so once in an alert the
                              operator may not have been looking at. */}
                          {!isFFUFRunning && ffufRun && ffufRun.steps_blocked > 0 && (
                            <div className="text-danger small text-center mt-2">
                              {ffufRun.steps_blocked} step(s) were refused before the last run started
                            </div>
                          )}
                          {!isFFUFRunning && ffufRun && ffufRun.status === 'error' && (
                            <div className="text-danger small text-center mt-2">Last run failed</div>
                          )}
                          {!isFFUFRunning && ffufRun && ffufRun.status === 'cancelled' && (
                            <div className="text-white-50 small text-center mt-2">
                              Last run was cancelled
                            </div>
                          )}
                        </div>
                        <div className="card-actions">
                          {/* Settings, Configure, Scan, Results: settings first because they apply to
                              every round the flow contains, so they are the thing to get right before
                              building any of them. One Scan button, because which of endpoints,
                              headers and cookies gets fuzzed is a configuration decision rather than
                              three separate buttons. */}
                          <div className="d-flex justify-content-center gap-2">
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={handleOpenFFUFSettingsModal}
                              disabled={!activeTarget}
                            >
                              Settings
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={handleOpenFFUFConfigModal}
                              disabled={!activeTarget}
                            >
                              Configure
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={startFFUFFlow}
                              disabled={!activeTarget || isFFUFRunning}
                            >
                              <div className="btn-content">
                                {isFFUFRunning ? (
                                  <Spinner animation="border" size="sm" />
                                ) : (
                                  'Scan'
                                )}
                              </div>
                            </Button>
                            <Button
                              variant="outline-danger"
                              className="flex-fill"
                              onClick={handleOpenFFUFURLResultsModal}
                              disabled={!activeTarget}
                            >
                              Results
                            </Button>
                          </div>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                <h4 className="text-secondary mb-3 fs-5 mt-4">Consolidate Attack Vectors</h4>
                <HelpMeLearn section="urlConsolidateAttackVectors" />
                <Row className="mb-4">
                  <Col md={12}>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger mb-3">
                          Consolidate Attack Vectors
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic">
                          An attack vector is one request carrying user-controlled input the application
                          actually processes: a verb, a host, a path, the parameters in play, and the
                          single place a payload goes. Consolidate folds everything the crawls, the
                          archives, Arjun, x8 and FFUF found into one list of unique vectors to test.
                          Investigate then sends a canary through each one and records what came
                          back, so the scanners can be aimed at the vectors that already put your
                          input into a response.
                        </Card.Text>
                        {/* Metrics and buttons in one bottom-pinned block so the label row sits the
                            same distance above the buttons as it does on every other card. */}
                        <div className="mt-auto">
                          {/* TOTAL first, then coverage BY INSERTION POINT. The points sum to the
                              total, so showing the total alongside them says how much work there
                              is AND what it covers. A point at zero is greyed rather than explained:
                              it is the reason every tool below will report nothing wrong with that
                              insertion point. */}
                          {attackVectorCoverage && (
                            <Row className="text-center align-items-center mb-3">
                              <Col>
                                {/* The server's own total, not a client-side sum of the five points.
                                    They do agree today, but a vector whose insertion point the
                                    coverage endpoint does not enumerate would be silently dropped
                                    from a summed figure while still being scanned. */}
                                <div className={`fw-bold fs-4 ${attackVectorCounts.total > 0 ? 'text-danger' : 'text-secondary'}`}>
                                  {attackVectorCounts.total ?? 0}
                                </div>
                                <div className="text-muted small card-metric-label">Total</div>
                              </Col>
                              {/* The server's points first, in its order, then any canonical point
                                  it did not name. Taking the union rather than the server list
                                  alone is what puts Hash Fragment on the card against an API build
                                  that predates the fragment column: that build cannot store a
                                  fragment vector, so its zero is accurate, and the column stops
                                  appearing and disappearing across a rebuild. */}
                              {Array.from(new Set([
                                ...(attackVectorCoverage.points || []),
                                ...VECTOR_INSERTION_POINTS,
                              ])).map((point) => {
                                const n = (attackVectorCoverage.by_insertion_point || {})[point] ?? 0;
                                // A reflection on this insertion point makes the number GLOW rather
                                // than merely be red. Red already means "this point has vectors", so
                                // a second red says nothing new; the glow is the second channel, and
                                // it is the one that changes what the operator does next.
                                //
                                // ONE GLOW FOR ALL THREE GRADES. high, chain and low used to be two
                                // colours here, red and amber. The grades still mean three different
                                // things and the place they say so is the row, in words, next to the
                                // evidence. Two shades of glow on a number is a distinction nobody
                                // reads at a glance, and it made the card look broken.
                                const candidates = ((attackVectorReflection || {}).grades_by_point
                                  || {})[point] || {};
                                const high = candidates.xss_candidate_high ?? 0;
                                const chain = candidates.xss_candidate_chain ?? 0;
                                const low = candidates.xss_candidate_low ?? 0;
                                const reflecting = high + chain + low;
                                return (
                                  <Col key={point}>
                                    <div
                                      className={`fw-bold fs-4 ${n > 0 ? 'text-danger' : 'text-secondary'}`
                                        + (reflecting > 0 ? ' card-metric-candidate' : '')}
                                      title={reflecting > 0
                                        ? `${reflecting} vector(s) here reflect a payload back unencoded. Open the results for the grade.`
                                        : undefined}>
                                      {n}
                                    </div>
                                    <div className="text-muted small card-metric-label">
                                      {insertionPointLabel(point)}
                                    </div>
                                  </Col>
                                );
                              })}
                            </Row>
                          )}
                          {/* WHAT A CANARY DID WHEN IT WENT THROUGH EACH VECTOR.
                              Its own row under the coverage counts, because it answers a different
                              question: coverage says how much there is to test, this says which of
                              it is worth testing first.

                              Drawn only once the endpoint has answered. A row of zeroes on a target
                              nobody has probed would say "nothing reflects", and the truth is that
                              nothing was asked. */}
                          {/* AND WHEN IT COULD NOT BE READ, THAT IS WHAT THE ROW SAYS.
                              Never an empty space: an absent reflection row and a row of zeroes
                              both read as "nothing reflects here", and the difference between a
                              measurement and a failed read is the one this card exists to keep. */}
                          {attackVectorReflectionError && (
                            <Alert variant="dark"
                              className="border border-warning text-white-50 py-2 small mb-3">
                              {attackVectorReflectionError}
                            </Alert>
                          )}
                          {attackVectorReflection && (
                            <>
                              {/* Progress while it runs, and the reason the numbers are not moving
                                  when it is not. The denominator is the probe's own, not the vector
                                  total: a vector with five parameters is five requests. */}
                              {isProbingReflection && (
                                <div className="text-white-50 small text-center mb-3">
                                  <Spinner animation="border" size="sm" className="me-2" />
                                  {/* Two phases, so the line says which. The passive pass reads
                                      thousands of stored bodies before the active counter starts
                                      moving, and without a word for it the card sits at "0 of 143"
                                      looking stalled while real work is happening. */}
                                  {attackVectorReflection.cancelling
                                    ? 'cancelling'
                                    : attackVectorReflection.phase === 'passive'
                                      ? 'reading stored responses'
                                      : 'probing'}
                                  {!attackVectorReflection.cancelling
                                    && attackVectorReflection.phase !== 'passive'
                                    && attackVectorReflection.progress
                                    ? ` ${attackVectorReflection.progress.done ?? 0} of ${attackVectorReflection.progress.total ?? 0}`
                                    : ''}
                                  {/* The only way to stop a canary run that is already reaching a
                                      live target. Cooperative on the server: what has been probed
                                      stays probed and what has not stays not_probed. */}
                                  {!attackVectorReflection.cancelling && (
                                    <Button variant="link"
                                      className="p-0 ms-2 text-danger small align-baseline"
                                      onClick={handleCancelReflectionProbe}>
                                      cancel
                                    </Button>
                                  )}
                                </div>
                              )}
                            </>
                          )}
                          {/* THE THIRD PASS, IN ONE LINE, WITH ITS OWN WAY IN.
                              Not a seventh button. The row below is already six wide and wraps to
                              three rows at phone width; a seventh would wrap to four with one
                              orphan, and the operator has twice said this UI gets overbuilt. It
                              belongs here instead for a better reason than space: this is the
                              strip that already reports what Investigate is doing, the line
                              carries the headline number itself, and a link is the honest weight
                              for "read the coverage of the run you just started".

                              The line is NEVER ABSENT. A target whose classifiers have never run
                              says so, because that is the largest gap in coverage a target can
                              have and nothing else on this card would mention it. */}
                          {triageRunError && (
                            <Alert variant="dark"
                              className="border border-warning text-white-50 py-2 small mb-3">
                              {triageRunError}
                            </Alert>
                          )}
                          {triageLine && (
                            <div className="small text-center mb-3"
                              style={{ color: triageLine.unknown ? '#fd7e14' : 'rgba(255,255,255,0.55)' }}>
                              {triageLine.running && (
                                <Spinner animation="border" size="sm" className="me-2" />
                              )}
                              {triageLine.text}
                              <Button variant="link"
                                className="p-0 ms-2 text-danger small align-baseline"
                                data-triage-open="1"
                                onClick={() => setShowTriageRunModal(true)}
                                disabled={!activeTarget}>
                                triage coverage
                              </Button>
                              {triageRunning && !(triageRunStatus && triageRunStatus.cancelling) && (
                                <Button variant="link"
                                  className="p-0 ms-2 text-danger small align-baseline"
                                  onClick={handleCancelTriageRun}>
                                  cancel
                                </Button>
                              )}
                            </div>
                          )}
                          <Row className="g-2">
                            <Col xs={6} md={4} xxl>
                              {/* Consolidate first: it rebuilds the vector list from what the crawl
                                  saw and sends zero HTTP, so it is the natural first step before
                                  configuring and running Investigate against that list. */}
                              <Button variant="outline-danger" className="w-100"
                                onClick={handleConsolidateAttackVectors}
                                disabled={!activeTarget || isConsolidatingAttackVectors}>
                                <div className="btn-content">
                                  {isConsolidatingAttackVectors
                                    ? <Spinner animation="border" size="sm" />
                                    : 'Consolidate'}
                                </div>
                              </Button>
                            </Col>
                            <Col xs={6} md={4} xxl>
                              {/* Which endpoints Investigate covers, and how it probes them. */}
                              <Button variant="outline-danger" className="w-100"
                                onClick={handleOpenAttackVectorConfigureModal}
                                disabled={!activeTarget}>
                                Configure
                              </Button>
                            </Col>
                            <Col xs={6} md={4} xxl>
                              {/* NEXT TO CONSOLIDATE, NOT INSIDE IT. Consolidation sends zero HTTP
                                  requests and that is worth keeping: rebuilding the vector list is
                                  a safe, repeatable act, and this one puts a canary into every
                                  query parameter, path segment, cookie and header on the list.
                                  Pressing it is a decision about the target, so it is its own
                                  button. */}
                              <Button variant="outline-danger" className="w-100"
                                onClick={handleProbeReflection}
                                disabled={!activeTarget || isProbingReflection
                                  || isConsolidatingAttackVectors}
                                title="Three passes. Passive reads the requests and responses the crawl already stored and records every input whose value comes back, sending nothing. Active sends one canary per input on the SAFE verbs only; POST, PUT, PATCH and DELETE are never sent, and a body input is answered from the stored exchange instead. The classifier pass then probes each input for the attack classes enabled on the Configure tab, and it does not send a mutating (state-changing) request unless you raise the mutating allowance on the Configure tab, which is zero by default. Use the Configure tab to narrow which endpoints are in scope.">
                                <div className="btn-content">
                                  {isProbingReflection
                                    ? <Spinner animation="border" size="sm" />
                                    : 'Investigate'}
                                </div>
                              </Button>
                            </Col>
                            <Col xs={6} md={4} xxl>
                              <Button variant="outline-danger" className="w-100"
                                onClick={handleAddAttackVectorManually} disabled={!activeTarget}>
                                Add Manually
                              </Button>
                            </Col>
                            <Col xs={6} md={4} xxl>
                              <Button variant="outline-danger" className="w-100"
                                onClick={handleOpenUniqueAttackVectorsModal} disabled={!activeTarget}>
                                Unique Attack Vectors
                              </Button>
                            </Col>
                            <Col xs={6} md={4} xxl>
                              {/* Not findings. The vectors the evidence says are worth testing
                                  deeply, and which tool to point at each one. */}
                              <Button variant="outline-danger" className="w-100"
                                onClick={handleOpenPointersModal} disabled={!activeTarget}>
                                Pointers
                              </Button>
                            </Col>
                          </Row>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                {/* Testing the vectors. Each section is one vulnerability class and the tools that
                    find it; the cards come from data/attackTools.js so a tool is added by editing
                    data rather than by copying a hundred lines of markup. */}
                {ATTACK_TOOL_SECTIONS.map((section) => (
                  <div key={section.key}>
                    {/* No per-section settings button any more. The only one there was configured
                        the SSRF webhook, and that webhook belongs to REcollapse alone now, so it is
                        a tab on that tool's own Config modal where the operator is already looking. */}
                    <div className="d-flex align-items-center justify-content-between mt-4 mb-3">
                      <h4 className="text-secondary fs-5 mb-0">{section.title}</h4>
                    </div>
                    {/* Keyed off the same section key the cards come from, so adding a section to
                        attackTools.js and adding its lessons is all it takes. An unknown key
                        renders nothing rather than breaking the page. */}
                    <HelpMeLearn section={`attackTools:${section.key}`} />
                    <Row className="mb-4">
                      {section.tools.map((tool) => (
                        <Col md={section.tools.length >= 3 ? 4 : 6} key={tool.key}>
                          <AttackToolCard
                            tool={tool}
                            status={vectorToolStatus[tool.key]}
                            disabled={!activeTarget}
                            onConfig={(t) => handleAttackToolAction('Config', t)}
                            onScan={(t) => handleAttackToolAction('Scan', t)}
                            onResults={(t) => handleAttackToolAction('Results', t)}
                          />
                        </Col>
                      ))}
                    </Row>
                  </div>
                ))}

                <h4 className="text-secondary mb-3 fs-5 mt-4">Threat Modeling</h4>
                <HelpMeLearn section="threatModeling" />
                <Row className="mb-4">
                  <Col md={12}>
                    <Card className="shadow-sm h-100 text-center" style={{ minHeight: '200px' }}>
                      <Card.Body className="d-flex flex-column">
                        <Card.Title className="text-danger mb-3">
                          STRIDE Threat Model
                        </Card.Title>
                        <Card.Text className="text-white small fst-italic">
                          Perform comprehensive threat modeling using the STRIDE methodology to identify security threats across six categories. The counts below reflect the threat-model details filled out for this target so far.
                        </Card.Text>
                        {/* xs={2} md={5} rather than per-Col widths, because five equal columns do not
                            divide into Bootstrap's twelve and md={2} would wrap the longer labels. */}
                        <Row xs={2} md={5} className="g-3 justify-content-center mt-1 mb-2">
                          <Col>
                            <div className="fs-3 fw-bold text-danger">{threatModelCounts.questions}</div>
                            <div className="text-white small pb-4">High-Level Questions</div>
                          </Col>
                          <Col>
                            <div className="fs-3 fw-bold text-danger">{threatModelCounts.mechanisms}</div>
                            <div className="text-white small pb-4">Mechanisms</div>
                          </Col>
                          <Col>
                            <div className="fs-3 fw-bold text-danger">{threatModelCounts.notableObjects}</div>
                            <div className="text-white small pb-4">Notable Objects</div>
                          </Col>
                          <Col>
                            <div className="fs-3 fw-bold text-danger">{threatModelCounts.securityControls}</div>
                            <div className="text-white small pb-4">Security Controls</div>
                          </Col>
                          {/* Derived from the results already loaded for the accordion below rather than
                              counted by a separate request, so the two can never disagree and adding or
                              deleting a threat in the modal moves this number on close. */}
                          <Col>
                            <div className="fs-3 fw-bold text-danger">{threatModelResultCount}</div>
                            <div className="text-white small pb-4">Results</div>
                          </Col>
                        </Row>
                        <div className="mt-auto">
                          <Row className="g-2">
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenApplicationQuestionsModal}
                              >
                                High-Level Questions
                              </Button>
                            </Col>
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenMechanismsModal}
                              >
                                Mechanisms
                              </Button>
                            </Col>
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenNotableObjectsModal}
                              >
                                Notable Objects
                              </Button>
                            </Col>
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenSecurityControlsModal}
                              >
                                Security Controls
                              </Button>
                            </Col>
                            <Col>
                              <Button
                                variant="outline-danger"
                                className="w-100"
                                onClick={handleOpenThreatModelModal}
                              >
                                Threat Model
                              </Button>
                            </Col>
                          </Row>
                        </div>
                      </Card.Body>
                    </Card>
                  </Col>
                </Row>

                {/* The toggle sits on the header row, across from the section label, so it reads as
                    belonging to the whole section rather than to the first category card under it. */}
                <div className="d-flex justify-content-between align-items-center mb-3 mt-4" style={{ gap: '0.75rem' }}>
                  <div className="d-flex align-items-baseline flex-wrap" style={{ gap: '0.5rem' }}>
                    <h4 className="text-secondary fs-5 mb-0">Threat Model Results</h4>
                    {/* How much of the model has a flow behind it. Counted through visibleThreats,
                        the same helper every other read of these lists goes through, so a narrowed
                        filter moves this number with the per-category counts instead of contradicting
                        them. Silent while the links are unreadable: a zero there would assert nothing
                        is mapped, which is a claim about the server this client cannot make. */}
                    {!threatFlowLinksError && (() => {
                      const shown = Object.values(threatModelResults || {})
                        .flatMap((list) => visibleThreats(list, threatStatusFilter, threatSeverityFilter, threatAuthFilter));
                      if (shown.length === 0) return null;
                      const mapped = shown.filter((t) => (threatFlowLinksByThreat[String(t.id)] || []).length > 0).length;
                      return (
                        <span
                          className="text-white-50"
                          style={{ fontSize: '0.78rem' }}
                          title="A threat is demonstrated when a recorded or built request flow is mapped onto it."
                        >
                          {mapped} of {shown.length} shown have a flow mapped
                        </span>
                      );
                    })()}
                  </div>
                  <div className="d-flex align-items-center flex-wrap justify-content-end" style={{ gap: '0.75rem' }}>
                  {/* All three dropdowns are the same shape: a checkbox per option, all ticked by
                      default, and autoClose="outside" so several can be unticked without the menu
                      shutting after each click. The toggle button turns red when anything is off, so a
                      narrowed filter is visible without opening it - a filter you cannot see is how a
                      card comes to look empty for no apparent reason.

                      STATUS SITS LAST, where the "Hide rejected" switch it replaces used to sit, so
                      the control an operator reaches for by muscle memory is in the same place. It is
                      the only one carrying per-option counts, because it is the only one that
                      replaced a control which already showed them. */}
                  {[
                    { id: 'threat-severity-filter', title: 'Severity', options: THREAT_SEVERITY_FILTERS,
                      value: threatSeverityFilter, set: setThreatSeverityFilter },
                    { id: 'threat-auth-filter', title: 'Auth', options: THREAT_AUTH_FILTERS,
                      value: threatAuthFilter, set: setThreatAuthFilter },
                    { id: 'threat-status-filter', title: 'Status', options: THREAT_STATUS_FILTERS,
                      value: threatStatusFilter, set: setThreatStatusFilter, counts: threatStatusCounts },
                  ].map((f) => {
                    // Grey when everything is on, red when anything is filtered out. The state worth
                    // signalling is binary - "you are looking at a subset" - so the button says that
                    // and nothing else; the boxes themselves say which options are off.
                    const narrowed = f.options.some((o) => f.value[o.key] === false);
                    return (
                      <Dropdown key={f.id} autoClose="outside">
                        <Dropdown.Toggle
                          size="sm"
                          variant={narrowed ? 'outline-danger' : 'outline-secondary'}
                          id={f.id}
                          style={{ fontSize: '0.8rem' }}
                        >
                          {f.title}
                        </Dropdown.Toggle>
                        <Dropdown.Menu variant="dark" style={{ minWidth: '13rem' }}>
                          {f.options.map((o) => (
                            <div key={o.key} className="px-3 py-1">
                              <Form.Check
                                type="checkbox"
                                id={`${f.id}-${o.key}`}
                                // Counted across the WHOLE model rather than per card, because the
                                // filter is section-wide and the question it answers is "how much of
                                // this section is settled". A zero is printed rather than hidden:
                                // "Rejected (0)" is information, while a bare "Rejected" leaves the
                                // operator wondering whether the box does anything at all.
                                label={f.counts ? `${o.label} (${f.counts[o.key] || 0})` : o.label}
                                style={{ fontSize: '0.85rem' }}
                                checked={f.value[o.key] !== false}
                                onChange={(e) => f.set((prev) => ({ ...prev, [o.key]: e.target.checked }))}
                              />
                            </div>
                          ))}
                          <Dropdown.Divider />
                          <div className="px-3 pb-1">
                            <Button
                              variant="link"
                              size="sm"
                              className="p-0 text-info"
                              style={{ fontSize: '0.78rem' }}
                              onClick={() => f.set(allChecked(f.options))}
                            >
                              Select all
                            </Button>
                          </div>
                        </Dropdown.Menu>
                      </Dropdown>
                    );
                  })}
                  {/* Not a fourth entry in the dropdown array above: those all share a
                      {id,title,options,value,set} shape and this has no options to tick. It sits
                      beside them because it belongs to the same "how am I looking at this list"
                      group, even though it filters nothing. */}
                  <Form.Check
                    type="switch"
                    id="threat-show-animation"
                    className="text-white-50"
                    style={{ fontSize: '0.85rem' }}
                    label="Show Animation"
                    title="Validated threats glow. Turn this off to keep the green outline without the motion."
                    checked={threatShowAnimation}
                    onChange={(e) => setThreatShowAnimation(e.target.checked)}
                  />
                  </div>
                </div>
                <HelpMeLearn section="urlThreatModelResults" />
                {[
                  { key: 'spoofing', label: '(S)poofing', desc: 'Impersonation of users, systems, or data' },
                  { key: 'tampering', label: '(T)ampering', desc: 'Malicious modification of data or code' },
                  { key: 'repudiation', label: '(R)epudiation', desc: 'Denial of actions without proper logging' },
                  { key: 'information_disclosure', label: '(I)nformation Disclosure', desc: 'Exposure of sensitive information' },
                  { key: 'denial_of_service', label: '(D)enial of Service', desc: 'Preventing legitimate access' },
                  { key: 'elevation_of_privilege', label: '(E)levation of Privilege', desc: 'Gaining unauthorized elevated permissions' }
                ].map((cat) => (
                  <Row className="mb-4" key={cat.key}>
                    <Col md={12}>
                      <Card className="shadow-sm">
                        <Card.Body>
                          <div className="d-flex justify-content-between align-items-start mb-1">
                            <Card.Title className="text-danger mb-0">
                              {cat.label}
                              {/* Naming what is hidden, so a shrunken count cannot be mistaken for
                                  threats having disappeared from the model - and attributing each
                                  hidden row to the filter that ACTUALLY hid it.

                                  MEASURED CORRECTION, AND IT IS WHY THE SPLIT EXISTS. This used to
                                  print `total - visible` under the label "rejected hidden", which is
                                  only true when the rejected toggle is the only narrowed filter. On
                                  the live target, with "Hide rejected" on and the Low severity box
                                  unticked, the Denial of Service card read "1 rejected hidden" and
                                  Repudiation read "2 rejected hidden", and both categories hold zero
                                  rejected threats. Now that status is a four-option filter the label
                                  says "hidden by status" rather than naming one value, which is the
                                  same fix generalised: the number counts what the STATUS filter
                                  removed and nothing else. */}
                              {(() => {
                                const all = threatModelResults[cat.key] || [];
                                const shown = visibleThreats(all, threatStatusFilter, threatSeverityFilter, threatAuthFilter);
                                if (shown.length === 0) return null;
                                // Rows passing severity and auth with the status axis switched OFF.
                                // The gap between this and `shown` is exactly what the status filter
                                // removed; the gap between this and `all` is what the other two took.
                                const passOthers = visibleThreats(all, null, threatSeverityFilter, threatAuthFilter);
                                const parts = [`${shown.length} documented`];
                                if (passOthers.length > shown.length) {
                                  parts.push(`${passOthers.length - shown.length} hidden by status`);
                                }
                                if (all.length > passOthers.length) {
                                  parts.push(`${all.length - passOthers.length} hidden by severity or auth`);
                                }
                                return (
                                  <span className="text-white-50 ms-2" style={{ fontSize: '0.8rem', fontWeight: 400 }}>
                                    {parts.join(', ')}
                                  </span>
                                );
                              })()}
                            </Card.Title>
                            <Button
                              variant="outline-danger"
                              size="sm"
                              onClick={() => handleOpenPossibleAttacksModal(cat)}
                            >
                              Possible Attacks
                            </Button>
                          </div>
                          <Card.Text className="text-white-50 small fst-italic mb-3">
                            {cat.desc}
                          </Card.Text>
                          {visibleThreats(threatModelResults[cat.key], threatStatusFilter, threatSeverityFilter, threatAuthFilter).length === 0 ? (
                            <div className="text-center text-white-50 py-4">
                              {/* A category emptied BY THE FILTER must not claim there are no results:
                                  that sentence would be false, and it is the reading that makes an
                                  operator think the model lost data. */}
                              {(() => {
                                const all = (threatModelResults[cat.key] || []);
                                if (all.length === 0) {
                                  return 'There are currently no Threat Model results for this section.';
                                }
                                // Name the filter that is ACTUALLY responsible. Blaming the status
                                // filter when a severity box did the hiding sends the operator to the
                                // wrong control, and they conclude that control is broken.
                                const causes = [];
                                if (all.some((t) => threatStatusFilter[threatStatusKey(t)] === false)) {
                                  causes.push('the Status filter');
                                }
                                if (all.some((t) => threatSeverityFilter[threatSeverityKey(t)] === false)) {
                                  causes.push('the Severity filter');
                                }
                                if (all.some((t) => threatAuthFilter[threatAuthKey(t)] === false)) {
                                  causes.push('the Auth filter');
                                }
                                const n = `${all.length} result${all.length === 1 ? '' : 's'}`;
                                return causes.length
                                  ? `All ${n} in this section are hidden by ${causes.join(' and ')}. Change that to read them.`
                                  : `All ${n} in this section are hidden by the current filters.`;
                              })()}
                            </div>
                          ) : (
                            <Accordion data-bs-theme="dark" alwaysOpen>
                              {visibleThreats(threatModelResults[cat.key], threatStatusFilter, threatSeverityFilter, threatAuthFilter).map((threat, threatIndex) => (
                                <Accordion.Item
                                  // Keyed on the threat's own id rather than its position. The list is
                                  // now filterable, so an index-based eventKey would move an OPEN panel
                                  // onto a different threat the moment a Status box is unticked.
                                  eventKey={String(threat.id || threatIndex)}
                                  key={threat.id || threatIndex}
                                  // COMPOSED, never emptied. Two other places branch on this class
                                  // being truthy: an inline 1px border for the quiet states, and the
                                  // threat-body-panel wrapper. Clearing it to stop the glow would
                                  // silently thin the border and drop the panel behind the prose.
                                  className={[
                                    threatTestStatus(threat.test_status).className,
                                    threatTestStatus(threat.test_status).className && !threatShowAnimation
                                      ? 'threat-static'
                                      : '',
                                  ].filter(Boolean).join(' ')}
                                  style={{
                                    // The glowing state owns its own border in CSS, so only the two
                                    // quiet states set one here.
                                    ...(threatTestStatus(threat.test_status).className
                                      ? {}
                                      : { border: `1px solid ${threatTestStatus(threat.test_status).border}` }),
                                    marginBottom: '0.5rem',
                                  }}
                                >
                                  <Accordion.Header>
                                    <div className="d-flex justify-content-between align-items-start w-100 pe-2" style={{ gap: '12px' }}>
                                      <div className="d-flex flex-column text-start">
                                        {/* Severity and authentication sit side by side on one row above the
                                            mechanism, so this strip lays out horizontally while the column
                                            around it keeps stacking. It wraps rather than squeezing the
                                            badges when the header is narrow. */}
                                        {/* threat_code widens this guard: it is present on every row, so
                                            without it the strip would still be hidden on threats that have
                                            neither a severity nor a decided authenticated, which is most of
                                            the backfilled ones, and the code is exactly what those rows need
                                            most to be referrable. */}
                                        {(threat.threat_code || threatSeverity(threat.severity) || typeof threat.authenticated === 'boolean') && (
                                          <div className="d-flex flex-wrap align-items-center mb-1" style={{ gap: '0.25rem' }}>
                                            {/* First in the strip and monospaced, because it is an
                                                identifier to be read back out loud or typed into a
                                                prompt, not a label to be skimmed. */}
                                            {threat.threat_code && (
                                              <span
                                                title={'Reference this threat by its code, for example: "validate ' + threat.threat_code + '"'}
                                                style={{
                                                  backgroundColor: '#3a3f44',
                                                  color: '#e9ecef',
                                                  fontSize: '0.68rem',
                                                  fontWeight: 700,
                                                  letterSpacing: '0.08em',
                                                  padding: '0.15rem 0.5rem',
                                                  borderRadius: '0.25rem',
                                                  fontFamily: 'var(--bs-font-monospace, monospace)',
                                                }}
                                              >
                                                {threat.threat_code}
                                              </span>
                                            )}
                                            {threatSeverity(threat.severity) && (
                                              <span
                                                style={{
                                                  backgroundColor: threatSeverity(threat.severity).bg,
                                                  color: threatSeverity(threat.severity).fg,
                                                  fontSize: '0.68rem',
                                                  fontWeight: 700,
                                                  letterSpacing: '0.06em',
                                                  padding: '0.15rem 0.5rem',
                                                  borderRadius: '0.25rem',
                                                  textTransform: 'uppercase',
                                                }}
                                              >
                                                {threatSeverity(threat.severity).label}
                                              </span>
                                            )}
                                            {/* Only a real boolean renders. A null means nobody has decided yet,
                                                and a green "Unauthenticated" badge would assert the attack needs
                                                no credential rather than admit the question is still open. */}
                                            {typeof threat.authenticated === 'boolean' && (
                                              <span
                                                style={{
                                                  backgroundColor: threat.authenticated ? '#7f1d1d' : '#14532d',
                                                  color: threat.authenticated ? '#fecaca' : '#bbf7d0',
                                                  fontSize: '0.68rem',
                                                  fontWeight: 700,
                                                  letterSpacing: '0.06em',
                                                  padding: '0.15rem 0.5rem',
                                                  borderRadius: '0.25rem',
                                                  textTransform: 'uppercase',
                                                }}
                                                title={threat.authenticated
                                                  ? 'The attacker must already hold an authenticated session'
                                                  : 'Reachable with no credential at all'}
                                              >
                                                {threat.authenticated ? 'Auth Required' : 'Unauthenticated'}
                                              </span>
                                            )}
                                          </div>
                                        )}
                                        <span className="text-danger" style={{ fontSize: '0.9rem' }}>
                                          {threatTitle(threat)}
                                        </span>
                                        <span className="text-white-50" style={{ fontSize: '0.75rem', wordBreak: 'break-all' }}>
                                          {threat.url}
                                        </span>
                                      </div>
                                      <Badge
                                        bg={threatTestStatus(threat.test_status).badge}
                                        // Only the amber state carries one, and it has to: Bootstrap
                                        // leaves a .bg-warning badge white, which is white on #ffc107
                                        // and unreadable. Undefined everywhere else, which is the
                                        // default white the other three already rely on.
                                        text={threatTestStatus(threat.test_status).text}
                                        className="flex-shrink-0 d-flex align-items-center gap-1"
                                        style={threat.test_status === 'validated'
                                          ? {
                                              // Explicit colour rather than bg="success": the glow uses the
                                              // brighter #20c997 because #198754 barely reads on the dark
                                              // card, and a badge in a different green to its own halo
                                              // looks like a mistake.
                                              backgroundColor: '#20c997',
                                              color: '#04231a',
                                              fontWeight: 600,
                                              fontSize: '0.8rem',
                                              padding: '0.4em 0.7em',
                                              // Gated on the toggle as well as the status: this
                                              // halo is inline, so no CSS class can reach it and it
                                              // would otherwise keep glowing with animation off.
                                              boxShadow: threatShowAnimation
                                                ? '0 0 12px rgba(32,201,151,0.95)'
                                                : 'none',
                                            }
                                          : undefined}
                                      >
                                        {threat.test_status === 'validated' && (
                                          <i className="bi bi-trophy-fill" />
                                        )}
                                        {threatTestStatus(threat.test_status).label}
                                      </Badge>
                                    </div>
                                  </Accordion.Header>
                                  <Accordion.Body className="bg-dark">
                                    {/* Only the glowing state needs the panel; on a quiet item it would
                                        be a box around nothing. */}
                                    <div className={threatTestStatus(threat.test_status).className ? 'threat-body-panel' : ''}>
                                    {/* Deliberately repeats the accordion header. Once the item is open the
                                        header is easy to lose track of, especially on the long entries, so
                                        the reader gets told again what they are looking at. Rendered on
                                        every item, not just the glowing ones, so the layout does not
                                        change shape depending on test status. */}
                                    <div className="mb-3 pb-2 border-bottom border-secondary">
                                      <div className="text-danger" style={{ fontSize: '0.95rem', fontWeight: 600 }}>
                                        {threatTitle(threat)}
                                      </div>
                                    </div>
                                    {/* The two reader-facing sections come FIRST. Before these, the only
                                        way to learn what a threat actually was involved reading a
                                        numbered attack procedure, which is a lot of work for a
                                        question that deserves one line. */}
                                    {threat.one_sentence && (
                                      <div className="mb-3">
                                        <div className="text-white-50 mb-1" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          DESCRIBE THE ATTACK IN ONE SENTENCE
                                        </div>
                                        <div className="text-white" style={{ fontSize: '0.95rem', fontWeight: 500, lineHeight: 1.5 }}>
                                          {threat.one_sentence}
                                        </div>
                                      </div>
                                    )}
                                    {threat.summary && (
                                      <div className="mb-3">
                                        <div className="text-white-50 mb-1" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          SUMMARY
                                        </div>
                                        <div className="text-white" style={{ fontSize: '0.85rem', lineHeight: 1.6 }}>
                                          {threat.summary}
                                        </div>
                                      </div>
                                    )}
                                    {threat.url && (
                                      <div className="mb-3">
                                        <div className="text-white-50 mb-1" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          WHERE
                                        </div>
                                        <a
                                          href={threat.url}
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          className="text-info"
                                          style={{ fontSize: '0.8rem', wordBreak: 'break-all' }}
                                        >
                                          {threat.url}
                                        </a>
                                      </div>
                                    )}
                                    {threat.steps.length > 0 && (
                                      <div className="mb-3">
                                        <div className="text-white-50 mb-1" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          HOW THE ATTACK IS CARRIED OUT
                                        </div>
                                        <ol className="text-white ps-3 mb-0" style={{ fontSize: '0.82rem' }}>
                                          {threat.steps.map((step, stepIndex) => (
                                            <li key={stepIndex} className="mb-2">{step}</li>
                                          ))}
                                        </ol>
                                      </div>
                                    )}
                                    {(threat.impact_customer_data || threat.impact_attacker_scope || threat.impact_company_reputation) && (
                                      <div className="mb-3">
                                        <div className="text-white-50 mb-2" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          IMPACT
                                        </div>
                                        {[
                                          { label: 'Customer data', text: threat.impact_customer_data },
                                          { label: 'Attacker scope', text: threat.impact_attacker_scope },
                                          { label: 'Company reputation', text: threat.impact_company_reputation },
                                        ].filter((row) => row.text).map((row) => (
                                          <div key={row.label} className="mb-2">
                                            <div className="text-warning" style={{ fontSize: '0.74rem' }}>{row.label}</div>
                                            <div className="text-white" style={{ fontSize: '0.82rem' }}>{row.text}</div>
                                          </div>
                                        ))}
                                      </div>
                                    )}
                                    {threat.security_controls.length > 0 && (
                                      <div>
                                        <div className="text-white-50 mb-2" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                          SECURITY CONTROLS IN THE WAY
                                        </div>
                                        {threat.security_controls.map((sc, scIndex) => (
                                          <div key={scIndex} className="mb-2">
                                            <div className="text-warning" style={{ fontSize: '0.74rem' }}>
                                              {sc.control || 'Unnamed control'}
                                            </div>
                                            {sc.explanation && (
                                              <div className="text-white" style={{ fontSize: '0.82rem' }}>{sc.explanation}</div>
                                            )}
                                          </div>
                                        ))}
                                      </div>
                                    )}
                                    {/* Which recorded or built sequence demonstrates this threat.
                                        In the BODY and not the header: the header already carries
                                        severity, auth and test status, and this is a control the
                                        operator uses while reading the threat rather than while
                                        scanning the list. */}
                                    <ThreatFlowLinks
                                      threat={threat}
                                      links={threatFlowLinksByThreat[String(threat.id)] || []}
                                      flows={threatFlowChoices}
                                      flowsById={threatFlowChoicesById}
                                      flowsTotal={threatFlowChoicesTotal}
                                      flowsLoading={threatFlowChoicesLoading}
                                      flowsError={threatFlowChoicesError}
                                      linksError={threatFlowLinksError}
                                      actionError={threatFlowActionError
                                        && threatFlowActionError.threat_id === String(threat.id)
                                        ? threatFlowActionError.message
                                        : ''}
                                      busy={threatFlowBusyId === String(threat.id)}
                                      onLink={(threatId, flowId) => setThreatFlowLink(threatId, flowId, false)}
                                      onUnlink={(threatId, flowId) => setThreatFlowLink(threatId, flowId, true)}
                                      onSetNote={(threatId, flowId, note) =>
                                        setThreatFlowLink(threatId, flowId, false, note)}
                                    />
                                    {/* The operator's own notes on this threat, after the evidence
                                        and before the verdict. Collapsed and unfetched until opened:
                                        the list route is per threat, so anything eager here is one
                                        request per threat on a 193-threat target. */}
                                    <ThreatNotes
                                      threat={threat}
                                      notes={threatNotesByThreat[String(threat.id)] || []}
                                      loaded={threatNotesLoaded[String(threat.id)] === true}
                                      loading={threatNotesLoading[String(threat.id)] === true}
                                      error={threatNotesError[String(threat.id)] || ''}
                                      actionError={threatNotesActionError
                                        && threatNotesActionError.threat_id === String(threat.id)
                                        ? threatNotesActionError.message
                                        : ''}
                                      busy={threatNotesBusyId === String(threat.id)}
                                      onOpen={fetchThreatNotes}
                                      onCreate={createThreatNote}
                                      onUpdate={updateThreatNote}
                                      onDelete={deleteThreatNote}
                                    />
                                    {/* THE VERDICT ROW STAYS LAST. It is the control clicked most and
                                        it has to be findable at the bottom of the body without
                                        reading past anything; that is why the notes block above is
                                        collapsed by default.

                                        flex-wrap because there are now three verdict buttons plus
                                        Clear on one row, and "Not Enough Info" is the widest label
                                        of the set. Un-wrapped, a narrow card pushes Clear off the
                                        end rather than shrinking anything. */}
                                    <div className="d-flex align-items-center flex-wrap gap-2 mt-3 pt-3 border-top border-secondary">
                                      <span className="text-white-50" style={{ fontSize: '0.72rem', letterSpacing: '0.04em' }}>
                                        TESTED?
                                      </span>
                                      <Button
                                        variant={threat.test_status === 'validated' ? 'success' : 'outline-success'}
                                        size="sm"
                                        onClick={() => handleSetThreatTestStatus(threat.id, 'validated')}
                                      >
                                        Validate
                                      </Button>
                                      <Button
                                        variant={threat.test_status === 'rejected' ? 'danger' : 'outline-danger'}
                                        size="sm"
                                        onClick={() => handleSetThreatTestStatus(threat.id, 'rejected')}
                                      >
                                        Reject
                                      </Button>
                                      {/* Labelled with the status rather than an imperative, because
                                          Validate and Reject are things you concluded and this one is
                                          not: there is no verb for "I ran it and still do not know".
                                          It matches the badge word for word so the click and its
                                          result are recognisably the same thing. */}
                                      <Button
                                        variant={threat.test_status === 'not_enough_info' ? 'warning' : 'outline-warning'}
                                        size="sm"
                                        onClick={() => handleSetThreatTestStatus(threat.id, 'not_enough_info')}
                                        title="The test was attempted and could not be settled: a missing precondition, an ambiguous refusal, or a control arm that did not pass. This is not a rejection."
                                      >
                                        Not Enough Info
                                      </Button>
                                      {threat.test_status && threat.test_status !== 'untested' && (
                                        <Button
                                          variant="outline-secondary"
                                          size="sm"
                                          onClick={() => handleSetThreatTestStatus(threat.id, 'untested')}
                                        >
                                          Clear
                                        </Button>
                                      )}
                                    </div>
                                    </div>
                                  </Accordion.Body>
                                </Accordion.Item>
                              ))}
                            </Accordion>
                          )}
                        </Card.Body>
                      </Card>
                    </Col>
                  </Row>
                ))}
              </div>
            )}
          </div>
        </Fade>
      )}
      <Suspense fallback={<div />}>
        <MetaDataModal
          showMetaDataModal={showMetaDataModal}
          handleCloseMetaDataModal={handleCloseMetaDataModal}
          metaDataResults={mostRecentMetaDataScan}
          targetURLs={targetURLs}
          setTargetURLs={setMetaDataTargetURLs}
          fetchScopeTargets={fetchScopeTargets}
          onPopulateBurp={handleOpenToolsModalWithUrls}
        />
      </Suspense>
      <Suspense fallback={<div />}>
        <ConfigureMetaDataModal
          show={showConfigureMetaDataModal}
          handleClose={handleCloseConfigureMetaDataModal}
          targetURLs={targetURLs}
          onSaveConfig={handleSaveMetaDataConfig}
          currentConfig={activeTarget ? metaDataScanConfigs[activeTarget.id] : null}
        />
      </Suspense>
      <Suspense fallback={<div />}>
        <ROIReport
          show={showROIReport}
          onHide={handleCloseROIReport}
          targetURLs={targetURLs}
          setTargetURLs={setRoiTargetURLs}
          fetchScopeTargets={fetchScopeTargets}
        />
      </Suspense>
      <Modal data-bs-theme="dark" show={showAutoScanHistoryModal} onHide={handleCloseAutoScanHistoryModal} size="xl" dialogClassName="modal-90w">
        <Modal.Header closeButton>
          <Modal.Title className='text-danger'>Auto Scan History</Modal.Title>
        </Modal.Header>
        <Modal.Body style={{overflowX: 'auto'}}>
          <Table striped bordered hover responsive>
            <thead>
              <tr>
                <th className="text-center">Start Time</th>
                <th className="text-center">Duration</th>
                <th className="text-center">Status</th>
                <th className="text-center">Consolidated Subdomains</th>
                <th className="text-center">Live Web Servers</th>
                <th colSpan={6} className="text-center bg-dark border-danger">Subdomain Scraping</th>
                <th className="text-center bg-dark border-danger">R1</th>
                <th colSpan={2} className="text-center bg-dark border-danger">Brute Force</th>
                <th className="text-center bg-dark border-danger">R2</th>
                <th colSpan={2} className="text-center bg-dark border-danger">JS/Link Discovery</th>
                <th className="text-center bg-dark border-danger">R3</th>
                <th className="text-center bg-dark border-danger">Metadata</th>
              </tr>
              <tr>
                <th colSpan={5}></th>
                <th className="text-center" style={{width: '40px'}}>AM</th>
                <th className="text-center" style={{width: '40px'}}>SL3</th>
                <th className="text-center" style={{width: '40px'}}>AF</th>
                <th className="text-center" style={{width: '40px'}}>GAU</th>
                <th className="text-center" style={{width: '40px'}}>CTL</th>
                <th className="text-center" style={{width: '40px'}}>SF</th>
                <th className="text-center" style={{width: '40px'}}>HX1</th>
                <th className="text-center" style={{width: '40px'}}>SDS</th>
                <th className="text-center" style={{width: '40px'}}>CWL</th>
                <th className="text-center" style={{width: '40px'}}>HX2</th>
                <th className="text-center" style={{width: '40px'}}>GS</th>
                <th className="text-center" style={{width: '40px'}}>SDZ</th>
                <th className="text-center" style={{width: '40px'}}>HX3</th>
                <th className="text-center" style={{width: '40px'}}>MD</th>
              </tr>
            </thead>
            <tbody>
              {(!autoScanSessions || autoScanSessions.length === 0) ? (
                <tr>
                  <td colSpan={19} className="text-center text-white-50">
                    No auto scan sessions found for this target.
                  </td>
                </tr>
              ) : (
                autoScanSessions.map((session) => (
                  <tr key={session.session_id}>
                    <td>{session.start_time}</td>
                    <td>{session.duration || '-'}</td>
                    <td>
                      <span className={`text-${session.status === 'completed' ? 'success' : session.status === 'cancelled' ? 'warning' : 'primary'}`}>
                        {session.status.charAt(0).toUpperCase() + session.status.slice(1)}
                      </span>
                    </td>
                    <td className="text-center"><strong>{session.final_consolidated_subdomains || '0'}</strong></td>
                    <td className="text-center"><strong>{session.final_live_web_servers || '0'}</strong></td>
                    <td className="text-center">{session.config?.amass ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.sublist3r ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.assetfinder ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.gau ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.ctl ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.subfinder ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.httpx_round1 ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.shuffledns ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.cewl ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.httpx_round2 ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.gospider ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.subdomainizer ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{session.config?.httpx_round3 ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                    <td className="text-center">{(session.config?.metadata || session.config?.nuclei_screenshot) ? <span className="text-success fw-bold">✓</span> : <span className="text-secondary">-</span>}</td>
                  </tr>
                ))
              )}
            </tbody>
          </Table>
        </Modal.Body>
      </Modal>
      {showCTLCompanyHistoryModal && (<Suspense fallback={null}><CTLCompanyHistoryModal
        showCTLCompanyHistoryModal={showCTLCompanyHistoryModal}
        handleCloseCTLCompanyHistoryModal={handleCloseCTLCompanyHistoryModal}
        ctlCompanyScans={ctlCompanyScans}
      /></Suspense>)}

      {showMetabigorCompanyResultsModal && (<Suspense fallback={null}><MetabigorCompanyResultsModal
        showMetabigorCompanyResultsModal={showMetabigorCompanyResultsModal}
        handleCloseMetabigorCompanyResultsModal={handleCloseMetabigorCompanyResultsModal}
        metabigorCompanyResults={mostRecentMetabigorCompanyScan}
        setShowToast={setShowToast}
      /></Suspense>)}

      {showMetabigorCompanyHistoryModal && (<Suspense fallback={null}><MetabigorCompanyHistoryModal
        showMetabigorCompanyHistoryModal={showMetabigorCompanyHistoryModal}
        handleCloseMetabigorCompanyHistoryModal={handleCloseMetabigorCompanyHistoryModal}
        metabigorCompanyScans={metabigorCompanyScans}
      /></Suspense>)}

      <Modal data-bs-theme="dark" show={showGoogleDorkingResultsModal} onHide={handleCloseGoogleDorkingResultsModal} size="lg">
        <Modal.Header closeButton>
          <Modal.Title className='text-danger'>Google Dorking Results</Modal.Title>
        </Modal.Header>
        <Modal.Body>
          {googleDorkingDomains.length === 0 ? (
            <div className="text-center py-4">
              <p className="text-white">No domains discovered yet.</p>
              <p className="text-white-50 small">
                Use the Manual Google Dorking tool to discover and add company domains.
              </p>
            </div>
          ) : (
            <div>
              <p className="text-white mb-3">
                Discovered domains for <strong>{activeTarget?.scope_target}</strong>:
              </p>
              <ListGroup variant="flush">
                {googleDorkingDomains.map((domainData) => (
                  <ListGroup.Item 
                    key={domainData.id} 
                    className="bg-dark border-secondary d-flex justify-content-between align-items-center"
                  >
                    <div>
                      <span className="text-white">{domainData.domain}</span>
                      <br />
                      <div className="text-muted small card-metric-label">
                        Added: {new Date(domainData.created_at).toLocaleDateString()}
                      </div>
                    </div>
                    <Button 
                      variant="outline-danger" 
                      size="sm"
                      onClick={() => deleteGoogleDorkingDomain(domainData.id)}
                      title="Delete domain"
                    >
                      <i className="bi bi-trash"></i>
                    </Button>
                  </ListGroup.Item>
                ))}
              </ListGroup>
              <div className="mt-3 text-center">
                <div className="text-muted small card-metric-label">
                  Total domains discovered: {googleDorkingDomains.length}
                </div>
              </div>
            </div>
          )}
        </Modal.Body>
        <Modal.Footer>
          <Button variant="secondary" onClick={handleCloseGoogleDorkingResultsModal}>
            Close
          </Button>
        </Modal.Footer>
      </Modal>

      <Modal data-bs-theme="dark" show={showReverseWhoisResultsModal} onHide={handleCloseReverseWhoisResultsModal} size="lg">
        <Modal.Header closeButton>
          <Modal.Title className='text-danger'>Reverse Whois Results</Modal.Title>
        </Modal.Header>
        <Modal.Body>
          {reverseWhoisDomains.length === 0 ? (
            <div className="text-center py-4">
              <p className="text-white">No domains discovered yet.</p>
              <p className="text-white-50 small">
                Use the Manual Reverse Whois tool to discover and add company domains.
              </p>
            </div>
          ) : (
            <div>
              <p className="text-white mb-3">
                Discovered domains for <strong>{activeTarget?.scope_target}</strong>:
              </p>
              <ListGroup variant="flush">
                {reverseWhoisDomains.map((domainData) => (
                  <ListGroup.Item 
                    key={domainData.id} 
                    className="bg-dark border-secondary d-flex justify-content-between align-items-center"
                  >
                    <div>
                      <span className="text-white">{domainData.domain}</span>
                      <br />
                      <div className="text-muted small card-metric-label">
                        Added: {new Date(domainData.created_at).toLocaleDateString()}
                      </div>
                    </div>
                    <Button 
                      variant="outline-danger" 
                      size="sm"
                      onClick={() => deleteReverseWhoisDomain(domainData.id)}
                      title="Delete domain"
                    >
                      <i className="bi bi-trash"></i>
                    </Button>
                  </ListGroup.Item>
                ))}
              </ListGroup>
              <div className="mt-3 text-center">
                <div className="text-muted small card-metric-label">
                  Total domains discovered: {reverseWhoisDomains.length}
                </div>
              </div>
            </div>
          )}
        </Modal.Body>
        <Modal.Footer>
          <Button variant="secondary" onClick={handleCloseReverseWhoisResultsModal}>
            Close
          </Button>
        </Modal.Footer>
      </Modal>

      <Modal data-bs-theme="dark" show={showGoogleDorkingHistoryModal} onHide={handleCloseGoogleDorkingHistoryModal} size="lg">
        <Modal.Header closeButton>
          <Modal.Title className='text-danger'>Google Dorking History</Modal.Title>
        </Modal.Header>
        <Modal.Body>
          <p className="text-white">Google Dorking scan history will be displayed here once functionality is implemented.</p>
        </Modal.Body>
      </Modal>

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

      {showSubfinderResultsModal && (<Suspense fallback={null}><SubfinderResultsModal
        showSubfinderResultsModal={showSubfinderResultsModal}
        handleCloseSubfinderResultsModal={handleCloseSubfinderResultsModal}
        subfinderResults={mostRecentSubfinderScan}
      /></Suspense>)}

      {showAPIKeysConfigModal && (<Suspense fallback={null}><APIKeysConfigModal
        show={showAPIKeysConfigModal}
        handleClose={() => setShowAPIKeysConfigModal(false)}
        onOpenSettings={() => {
          setShowAPIKeysConfigModal(false);
          setSettingsModalInitialTab('api-keys');
          setShowSettingsModal(true);
        }}
        onApiKeySelected={handleApiKeySelected}
      /></Suspense>)}

      {showSecurityTrailsCompanyResultsModal && (
        <Suspense fallback={null}><SecurityTrailsCompanyResultsModal
          show={showSecurityTrailsCompanyResultsModal}
          handleClose={handleCloseSecurityTrailsCompanyResultsModal}
          scan={mostRecentSecurityTrailsCompanyScan}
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
        scan={mostRecentCensysCompanyScan}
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
        scan={mostRecentGitHubReconScan}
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
        scan={mostRecentShodanCompanyScan}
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
      {showTrimRootDomainsModal && (<Suspense fallback={null}><TrimRootDomainsModal
        show={showTrimRootDomainsModal}
        handleClose={handleCloseTrimRootDomainsModal}
        activeTarget={activeTarget}
        onDomainsDeleted={handleDomainsDeleted}
      /></Suspense>)}
      {showTrimNetworkRangesModal && (<Suspense fallback={null}><TrimNetworkRangesModal
        show={showTrimNetworkRangesModal}
        handleClose={handleCloseTrimNetworkRangesModal}
        activeTarget={activeTarget}
        onDomainsDeleted={handleDomainsDeleted}
      /></Suspense>)}
      {showLiveWebServersResultsModal && (<Suspense fallback={null}><LiveWebServersResultsModal
        show={showLiveWebServersResultsModal}
        onHide={handleCloseLiveWebServersResultsModal}
        activeTarget={activeTarget}
        consolidatedNetworkRanges={consolidatedNetworkRanges}
        mostRecentIPPortScan={mostRecentIPPortScan}
        onPopulateBurp={handleOpenToolsModalWithUrls}
      /></Suspense>)}
      {showAmassEnumConfigModal && (<Suspense fallback={null}><AmassEnumConfigModal
        show={showAmassEnumConfigModal}
        handleClose={handleCloseAmassEnumConfigModal}
        activeTarget={activeTarget}
        consolidatedCompanyDomains={consolidatedCompanyDomains}
        onSaveConfig={handleAmassEnumConfigSave}
      /></Suspense>)}
      {showAmassIntelConfigModal && (<Suspense fallback={null}><AmassIntelConfigModal
        show={showAmassIntelConfigModal}
        handleClose={handleCloseAmassIntelConfigModal}
        activeTarget={activeTarget}
        consolidatedNetworkRanges={consolidatedNetworkRanges}
        onSaveConfig={handleAmassIntelConfigSave}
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
        show={showCloudEnumConfigModal}
        handleClose={handleCloseCloudEnumConfigModal}
        activeTarget={activeTarget}
        onSaveConfig={handleCloudEnumConfigSave}
      /></Suspense>)}

      {showNucleiConfigModal && (<Suspense fallback={null}><NucleiConfigModal
        show={showNucleiConfigModal}
        handleClose={handleCloseNucleiConfigModal}
        activeTarget={activeTarget}
        onSaveConfig={handleNucleiConfigSave}
        mode="company"
      /></Suspense>)}

      {showWildcardNucleiConfigModal && (<Suspense fallback={null}><NucleiConfigModal
        show={showWildcardNucleiConfigModal}
        handleClose={handleCloseWildcardNucleiConfigModal}
        activeTarget={activeTarget}
        onSaveConfig={handleWildcardNucleiConfigSave}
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

      {showKatanaURLResultsModal && (<Suspense fallback={null}><KatanaURLResultsModal
        show={showKatanaURLResultsModal}
        handleClose={handleCloseKatanaURLResultsModal}
        activeTarget={activeTarget}
        mostRecentKatanaURLScan={mostRecentKatanaURLScan}
      /></Suspense>)}

      {showLinkFinderURLResultsModal && (<Suspense fallback={null}><LinkFinderURLResultsModal
        show={showLinkFinderURLResultsModal}
        handleClose={handleCloseLinkFinderURLResultsModal}
        activeTarget={activeTarget}
        mostRecentLinkFinderURLScan={mostRecentLinkFinderURLScan}
      /></Suspense>)}

      {showWaybackURLsResultsModal && (<Suspense fallback={null}><WaybackURLsResultsModal
        show={showWaybackURLsResultsModal}
        handleClose={handleCloseWaybackURLsResultsModal}
        activeTarget={activeTarget}
        mostRecentWaybackURLsScan={mostRecentWaybackURLsScan}
      /></Suspense>)}

      {showGAUURLResultsModal && (<Suspense fallback={null}><GAUURLResultsModal
        show={showGAUURLResultsModal}
        handleClose={handleCloseGAUURLResultsModal}
        activeTarget={activeTarget}
        mostRecentGAUURLScan={mostRecentGAUURLScan}
      /></Suspense>)}

      {showGoSpiderURLResultsModal && (<Suspense fallback={null}><GoSpiderURLResultsModal
        show={showGoSpiderURLResultsModal}
        handleClose={handleCloseGoSpiderURLResultsModal}
        activeTarget={activeTarget}
        mostRecentGoSpiderURLScan={mostRecentGoSpiderURLScan}
      /></Suspense>)}

      {showArjunConfigModal && (<Suspense fallback={null}><ArjunConfigModal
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
        show={showWAFProbeConfigModal}
        handleClose={() => setShowWAFProbeConfigModal(false)}
        activeTarget={activeTarget}
        // Saving is the only thing that changes the configured count, so the card is refreshed here
        // rather than polled.
        onSaved={() => void loadWAFProbeTargetCount()}
        onRunNow={(cfg) => startWAFProbeScan(cfg)}
      /></Suspense>)}

      {!!crawlerConfigTool && (<Suspense fallback={null}><CrawlerConfigModal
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

      {showAuthFlowModal && (<Suspense fallback={null}><AuthFlowModal
        show={showAuthFlowModal}
        handleClose={handleCloseAuthFlowModal}
        category={authFlowCategory}
        activeTarget={activeTarget}
        onFlowsChange={fetchAuthFlowCounts}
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
        scopeTargetId={activeTarget?.id}
        scopeTargetUrl={activeTarget?.scope_target}
      /></Suspense>)}

      {showClientIdentityModal && (<Suspense fallback={null}><ClientIdentityPatternsModal
        show={showClientIdentityModal}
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
        // A save used to leave the modal open with a line of grey text under the tabs, which on the
        // Webhook tab meant an operator could type a callback URL, press Save and have no idea
        // whether it took. The toast is the app's existing one, so this reads like every other save.
        onSaved={(message, variant) => {
          setToastTitle(variant === 'warning' ? 'Check this' : 'Saved');
          setToastVariant(variant || 'success');
          setToastMessage(message);
          setShowToast(true);
          setTimeout(() => setShowToast(false), variant === 'warning' ? 7000 : 4000);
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
      /></Suspense>)}

      {/* Reached from the header rather than a target card, so it takes the whole target list and
          picks its own. handleClose only flips the flag: the modal guards unsaved edits itself. */}
      {showNotesModal && (<Suspense fallback={null}><NotesModal
        show={showNotesModal}
        handleClose={() => setShowNotesModal(false)}
        scopeTargets={scopeTargets}
        activeTarget={activeTarget}
      /></Suspense>)}

      {/* Target independent: the knowledge base is the same corpus whatever is selected, which is why
          it hangs off the header rather than a workflow card. */}
      {/* Mounted only once opened. Rendering a lazy component with show={false}, which is what the
          other modals here do, still pulls its chunk on page load and so buys nothing. */}
      {showKnowledgeBaseModal && (
        <Suspense fallback={<div />}>
          <KnowledgeBaseModal
            show={showKnowledgeBaseModal}
            onHide={() => setShowKnowledgeBaseModal(false)}
          />
        </Suspense>
      )}
      </main>
    </Container>
  );
}

export default App;