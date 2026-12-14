/**
 * CryptoDashboardPage — main dashboard page component.
 *
 * Restructured to the team-blessed mockup ("Cryptography posture" view):
 * a posture rollup banner, four provenance-tagged status cards, upgraded
 * component table with per-row provenance and CR deep-links, the live
 * scan with route-termination badges + ACS boundary note, certificate
 * inventory with algorithm distribution + expiry warnings, and a derived
 * recommendations list. Every panel carries a data-source tag and the
 * legend at the top explains the palette.
 */

import React from 'react';
import {
  PageSection,
  Title,
  Grid,
  GridItem,
  Spinner,
  Alert,
  Divider,
} from '@patternfly/react-core';
import { DocumentTitle } from '@openshift-console/dynamic-plugin-sdk';
import { useClusterCryptoConfig } from '@/hooks/useClusterCryptoConfig';
import { useTlsProbe } from '@/hooks/useTlsProbe';
import { useFipsStatus } from '@/hooks/useFipsStatus';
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

import './CryptoDashboardPage.css';

const CryptoDashboardPage: React.FC = () => {
  const state = useClusterCryptoConfig();
  const probe = useTlsProbe();
  const fips = useFipsStatus();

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

      {/* Live TLS liveness scan (prober sidecar) */}
      <PageSection>
        <LiveProbeSection
          data={probe.data}
          scanning={probe.scanning}
          error={probe.error}
          rescan={probe.rescan}
        />
      </PageSection>

      <Divider />

      {/* Certificate inventory (derivable) */}
      <PageSection>
        <CertificateInventory
          certificates={state.certificates}
          sourceTag="derivable"
        />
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
