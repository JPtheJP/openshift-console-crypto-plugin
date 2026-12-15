/**
 * CryptoDashboardPage — main dashboard page component.
 *
 * Restructured to the team-blessed mockup ("Cryptography posture" view):
 * a posture rollup banner, four provenance-tagged status cards, upgraded
 * component table with per-row provenance and CR deep-links, and a derived
 * recommendations list. The two long detail views — the live scan with
 * route-termination badges + ACS boundary note, and the certificate
 * inventory with algorithm distribution + expiry warnings — are tabs
 * under the node crypto policy, so the recommendations stay within reach
 * instead of below two long tables. Clusters that host an OpenStack
 * (RHOSO) control plane get a third tab for it. Every panel carries a data-source
 * tag and the legend at the top explains the palette.
 */

import React from 'react';
import {
  PageSection,
  Title,
  Grid,
  GridItem,
  Spinner,
  Alert,
  Badge,
  Divider,
  Tab,
  Tabs,
  TabTitleText,
} from '@patternfly/react-core';
import { DocumentTitle } from '@openshift-console/dynamic-plugin-sdk';
import { useClusterCryptoConfig } from '@/hooks/useClusterCryptoConfig';
import { useTlsProbe } from '@/hooks/useTlsProbe';
import { useFipsStatus } from '@/hooks/useFipsStatus';
import { useRhoso } from '@/hooks/useRhoso';
import { summarizeProbe } from '@/utils/tlsProbe';
import { derivePosture, certCounts } from '@/utils/posture';
import { deriveRecommendations } from '@/utils/recommendations';
import { DataSourceTag, DATA_SOURCE_LEGEND } from './DataSourceTag';
import { PostureBanner } from './PostureBanner';
import { KeyExchangeCard } from './StatusCards/KeyExchangeCard';
import { SignatureCard } from './StatusCards/SignatureCard';
import { FipsCard } from './StatusCards/FipsCard';
import { OperatorsCard } from './StatusCards/OperatorsCard';
import { ComponentTable } from './ComponentTable/ComponentTable';
import { CryptoPolicySection } from './CryptoPolicy/CryptoPolicySection';
import { CertificateInventory } from './Certificates/CertificateInventory';
import { LiveProbeSection } from './LiveProbe/LiveProbeSection';
import { Recommendations } from './Recommendations/Recommendations';
import { RhosoSection } from './Rhoso/RhosoSection';

import './CryptoDashboardPage.css';

/**
 * Tab title that says what the tab holds without opening it: a count
 * once there is data, and a spinner while its scan runs.
 */
const TabLabel: React.FC<{
  text: string;
  count: number | null;
  countLabel: string;
  busy?: boolean;
}> = ({ text, count, countLabel, busy = false }) => (
  <TabTitleText>
    {text}
    {count !== null && (
      <>
        {' '}
        <Badge isRead screenReaderText={countLabel}>
          {count}
        </Badge>
      </>
    )}
    {busy && (
      <>
        {' '}
        <Spinner size="sm" isInline aria-label={`${text}: scan running`} />
      </>
    )}
  </TabTitleText>
);

type DetailTab = 'live' | 'certificates' | 'rhoso';

const CryptoDashboardPage: React.FC = () => {
  const [selectedTab, setSelectedTab] = React.useState<DetailTab>('live');
  const state = useClusterCryptoConfig();
  const probe = useTlsProbe();
  const fips = useFipsStatus();
  const rhoso = useRhoso();

  if (!state.loaded) {
    return (
      <>
        <DocumentTitle>Cluster Cryptography</DocumentTitle>
        <PageSection>
          <div className="crypto-dashboard__loading">
            <Spinner size="xl" />
            <p>Loading cluster crypto configuration…</p>
          </div>
        </PageSection>
      </>
    );
  }

  // --- Posture rollup (observed counts beat configured inference) ---
  const probeSummary =
    probe.data && probe.data.results.length > 0
      ? summarizeProbe(probe.data.results)
      : null;
  const posture = derivePosture({
    probe: probeSummary
      ? { pqCount: probeSummary.pqReady, total: probeSummary.total }
      : null,
    config: {
      enabledCount: state.components.filter((c) => c.mlKemEnabled).length,
      total: state.components.length,
    },
    certs: certCounts(state.certificates),
  });

  // Rough operator-observation proxy for the self-report shell: distinct
  // namespaces seen by the live scan (honest — namespaces, not operators).
  const observedNamespaces = probeSummary
    ? new Set(probe.data?.results.map((r) => r.namespace)).size
    : null;

  const recommendations = deriveRecommendations(state, probeSummary);

  // The OpenStack tab exists only while a control plane is present; if it
  // goes away while the tab is selected, fall back to the live scan.
  const rhosoData = rhoso.present && rhoso.data ? rhoso.data : null;
  const rhosoPorts = rhosoData?.scan?.results?.length ?? 0;
  const activeTab: DetailTab =
    selectedTab === 'rhoso' && !rhosoData ? 'live' : selectedTab;

  return (
    // No <Page> wrapper: the console host already renders the Page chrome
    // (masthead, sidebar, main area) around plugin routes. A nested Page
    // adds a second PatternFly page layout layer with its own padding
    // context — which shifted the dashboard content to the right.
    <>
      <DocumentTitle>Cluster Cryptography</DocumentTitle>
      <PageSection variant="default">
        <Title headingLevel="h1" size="2xl">
          Cluster Cryptography
        </Title>
        <p className="crypto-dashboard__subtitle">
          Cryptographic posture overview — TLS versions, post-quantum key
          exchange (ML-KEM), and post-quantum signatures (ML-DSA).
        </p>
        <p
          className="crypto-dashboard__subtitle"
          style={{ fontSize: 'var(--pf-t--global--font--size--xs)' }}
        >
          {DATA_SOURCE_LEGEND}
        </p>
      </PageSection>

      {/* Posture rollup banner */}
      <PageSection>
        <PostureBanner summary={posture} />
      </PageSection>

      {state.error && (
        <PageSection>
          <Alert variant="warning" title="Partial data" isInline>
            Some data could not be loaded: {state.error}
          </Alert>
        </PageSection>
      )}

      {/* Four provenance-tagged status cards */}
      <PageSection>
        <Grid hasGutter>
          <GridItem md={6} lg={3}>
            <KeyExchangeCard
              probeSummary={probeSummary}
              configEnabledCount={
                state.components.filter((c) => c.mlKemEnabled).length
              }
              configTotal={state.components.length}
            />
          </GridItem>
          <GridItem md={6} lg={3}>
            <SignatureCard certificates={state.certificates} />
          </GridItem>
          <GridItem md={6} lg={3}>
            <FipsCard summary={fips} />
          </GridItem>
          <GridItem md={6} lg={3}>
            <OperatorsCard observedNamespaces={observedNamespaces} />
          </GridItem>
        </Grid>
      </PageSection>

      <Divider />

      {/* Component detail table (configured surfaces) */}
      <PageSection>
        <Title headingLevel="h2" size="xl">
          Component Configuration{' '}
          <DataSourceTag kind="available-today" />
        </Title>
        <ComponentTable components={state.components} />
      </PageSection>

      <Divider />

      {/* Node crypto policy */}
      <PageSection>
        <CryptoPolicySection
          nodePolicies={state.nodePolicies}
          sourceTag="available-today"
        />
      </PageSection>

      <Divider />

      {/* Detail views as tabs. Panels mount on first selection and stay
          mounted, so switching back does not lose table state. */}
      <PageSection>
        <Tabs
          activeKey={activeTab}
          onSelect={(_event, key) => setSelectedTab(key as DetailTab)}
          aria-label="Cryptography detail views"
          mountOnEnter
        >
          {/* Live TLS liveness scan (prober sidecar) */}
          <Tab
            eventKey="live"
            title={
              <TabLabel
                text="Live TLS Liveness Scan"
                count={probe.data ? probe.data.results.length : null}
                countLabel="endpoints probed"
                busy={probe.scanning}
              />
            }
          >
            <div className="crypto-dashboard__tab-body">
              <LiveProbeSection
                data={probe.data}
                scanning={probe.scanning}
                error={probe.error}
                rescan={probe.rescan}
              />
            </div>
          </Tab>
          {/* Certificate inventory (derivable) */}
          <Tab
            eventKey="certificates"
            title={
              <TabLabel
                text="Certificate Inventory"
                count={state.certificates.length}
                countLabel="certificates"
              />
            }
          >
            <div className="crypto-dashboard__tab-body">
              <CertificateInventory
                certificates={state.certificates}
                sourceTag="derivable"
              />
            </div>
          </Tab>
          {/* OpenStack (RHOSO) — only on clusters that host a control plane */}
          {rhosoData && (
            <Tab
              eventKey="rhoso"
              title={
                <TabLabel
                  text="OpenStack (RHOSO) Cryptography"
                  count={rhosoPorts > 0 ? rhosoPorts : null}
                  countLabel="ports probed"
                  busy={rhoso.scanning}
                />
              }
            >
              <div className="crypto-dashboard__tab-body">
                <RhosoSection
                  data={rhosoData}
                  scanning={rhoso.scanning}
                  error={rhoso.error}
                  rescan={rhoso.rescan}
                />
              </div>
            </Tab>
          )}
        </Tabs>
      </PageSection>

      <Divider />

      {/* Actionable findings */}
      <PageSection>
        <Title headingLevel="h2" size="xl">
          Recommendations
        </Title>
        <Recommendations items={recommendations} />
      </PageSection>
    </>
  );
};

export default CryptoDashboardPage;
