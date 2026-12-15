/**
 * Section: OpenStack (RHOSO) cryptography.
 *
 * Rendered by the page ONLY when the prober reports an existing
 * OpenStackControlPlane. The generic live scan picks ports that look
 * like TLS (443, 8443, "https"); OpenStack services use their own ports
 * (Keystone 5000, AMQPS 5671, Galera 3306 behind STARTTLS, OVN
 * 6641/6642), so this section shows a dedicated scan of every TCP port
 * of every Service in the control plane namespace, next to the
 * TLS-everywhere settings and the cert-manager Certificates.
 */

import React from 'react';
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardTitle,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Flex,
  FlexItem,
  Label,
  Spinner,
  Title,
} from '@patternfly/react-core';
import { SyncAltIcon } from '@patternfly/react-icons';
import { Table, Thead, Tbody, Tr, Th, Td } from '@patternfly/react-table';
import type { RhosoEndpoint, RhosoStatus } from '@/models/types';
import {
  deriveRhosoFindings,
  orderRhosoEndpoints,
  rollupByComponent,
  summarizeRhoso,
  summarizeRhosoCertificates,
  tls12CipherWeaknesses,
} from '@/utils/rhoso';
import { DataSourceTag } from '../DataSourceTag';

interface RhosoSectionProps {
  data: RhosoStatus;
  scanning: boolean;
  error?: string;
  rescan: () => void;
  /** Injected for deterministic tests; defaults to the current time. */
  nowMs?: number;
}

const noteStyle: React.CSSProperties = {
  fontSize: 'var(--pf-t--global--font--size--xs)',
  color: 'var(--pf-t--global--color--200)',
};

const blockStyle: React.CSSProperties = {
  marginTop: 'var(--pf-t--global--spacer--lg)',
};

function onOff(value: boolean | null | undefined): React.ReactNode {
  if (value === true) return <Label color="green" isCompact>enabled</Label>;
  if (value === false) return <Label color="red" isCompact>disabled</Label>;
  return <Label color="grey" isCompact>not set in the CR</Label>;
}

function verdictLabel(e: RhosoEndpoint): React.ReactNode {
  switch (e.verdict) {
    case 'pq-ready':
      return <Label color="green">TLS 1.3 + ML-KEM</Label>;
    case 'modern-tls13':
      return <Label color="green">TLS 1.3 only</Label>;
    case 'legacy-tls12':
      return <Label color="orange">TLS 1.3, accepts 1.2</Label>;
    case 'tls12-only':
      return <Label color="red">TLS 1.2 only</Label>;
    case 'not-tls':
      return <Label color="red">No TLS</Label>;
    default:
      return (
        <Label color="grey">
          Unreachable{e.unreachableReason ? ` (${e.unreachableReason})` : ''}
        </Label>
      );
  }
}

function expiryText(notAfter: number | null, nowMs: number): string | null {
  if (!notAfter) return null;
  const days = Math.floor((notAfter * 1000 - nowMs) / (24 * 60 * 60 * 1000));
  const date = new Date(notAfter * 1000).toISOString().slice(0, 10);
  return days < 0 ? `expired ${date}` : `expires ${date} (${days} d)`;
}

export const RhosoSection: React.FC<RhosoSectionProps> = ({
  data,
  scanning,
  error,
  rescan,
  nowMs,
}) => {
  const now = nowMs ?? Date.now();
  const results = data.scan?.results ?? [];
  const summary = summarizeRhoso(results);
  const components = rollupByComponent(results);
  const ordered = orderRhosoEndpoints(results);
  const findings = deriveRhosoFindings(data, now);
  const certificates = data.certificates ?? [];
  const certSummary = summarizeRhosoCertificates(certificates, now);
  const finishedAt = data.scan?.finished
    ? new Date(data.scan.finished * 1000).toLocaleString()
    : undefined;

  return (
    <Card>
      <CardTitle>
        <Flex
          alignItems={{ default: 'alignItemsCenter' }}
          justifyContent={{ default: 'justifyContentSpaceBetween' }}
        >
          <FlexItem>
            OpenStack (RHOSO) Cryptography{' '}
            <DataSourceTag kind="available-today" />
          </FlexItem>
          <FlexItem>
            <Button
              variant="secondary"
              icon={<SyncAltIcon />}
              onClick={rescan}
              isDisabled={scanning}
            >
              {scanning ? 'Scanning…' : 'Rescan OpenStack'}
            </Button>
          </FlexItem>
        </Flex>
      </CardTitle>
      <CardBody>
        <p
          style={{
            fontSize: 'var(--pf-t--global--font--size--sm)',
            color: 'var(--pf-t--global--color--200)',
            marginBottom: 'var(--pf-t--global--spacer--md)',
          }}
        >
          Shown because an OpenStack control plane runs on this cluster.
          Every TCP port of every Service in its namespace is probed with
          real handshakes — API, messaging, database and OVN ports that
          the cluster-wide scan does not select — and compared with the
          TLS settings of the control plane and its certificates.
        </p>

        {error && (
          <Alert variant="warning" title="OpenStack scanner" isInline>
            {error}
          </Alert>
        )}
        {data.scan?.error && (
          <Alert variant="warning" title="OpenStack scan incomplete" isInline>
            {String(data.scan.error)}
          </Alert>
        )}

        {/* Configured: TLS-everywhere settings from the CRs */}
        {(data.controlPlanes ?? []).map((cp) => (
          <DescriptionList
            key={`${cp.namespace}/${cp.name}`}
            isHorizontal
            isCompact
            aria-label={`Control plane ${cp.name}`}
          >
            <DescriptionListGroup>
              <DescriptionListTerm>Control plane</DescriptionListTerm>
              <DescriptionListDescription>
                {cp.namespace}/{cp.name}
                {cp.version ? ` — ${cp.version}` : ''}
                {cp.ready === false ? ' (not ready)' : ''}
              </DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>Public endpoint TLS</DescriptionListTerm>
              <DescriptionListDescription>{onOff(cp.ingressTls)}</DescriptionListDescription>
            </DescriptionListGroup>
            <DescriptionListGroup>
              <DescriptionListTerm>Service-to-service TLS</DescriptionListTerm>
              <DescriptionListDescription>{onOff(cp.podLevelTls)}</DescriptionListDescription>
            </DescriptionListGroup>
            {cp.certificateAuthorities.length > 0 && (
              <DescriptionListGroup>
                <DescriptionListTerm>Certificate authorities</DescriptionListTerm>
                <DescriptionListDescription>
                  {cp.certificateAuthorities
                    .map(
                      (ca) =>
                        `${ca.name}${ca.expires ? ` (to ${ca.expires.slice(0, 10)})` : ''}`,
                    )
                    .join(', ')}
                </DescriptionListDescription>
              </DescriptionListGroup>
            )}
          </DescriptionList>
        ))}
        {(data.nodeSets ?? []).length > 0 && (
          <DescriptionList isHorizontal isCompact aria-label="Dataplane node sets">
            {(data.nodeSets ?? []).map((ns) => (
              <DescriptionListGroup key={`${ns.namespace}/${ns.name}`}>
                <DescriptionListTerm>Dataplane {ns.name}</DescriptionListTerm>
                <DescriptionListDescription>
                  {onOff(ns.tlsEnabled)} TLS, {ns.nodeCount} node(s) — configured
                  value, nodes not probed
                </DescriptionListDescription>
              </DescriptionListGroup>
            ))}
          </DescriptionList>
        )}

        {scanning && !results.length && (
          <div style={{ display: 'flex', gap: '8px', alignItems: 'center', margin: '16px 0' }}>
            <Spinner size="md" />
            <span>Scanning {data.scan?.targetCount || ''} OpenStack ports…</span>
          </div>
        )}

        {results.length > 0 && (
          <>
            <div style={{ ...blockStyle, fontSize: 'var(--pf-t--global--font--size--sm)' }}>
              {summary.total} ports probed — {summary.encrypted} encrypted,{' '}
              {summary.plaintext} without TLS, {summary.acceptsTls12} accepting TLS 1.2,{' '}
              {summary.pqReady} negotiating ML-KEM, {summary.unreachable} unreachable.
              {finishedAt && <> Last scanned {finishedAt}.</>}
            </div>

            {/* Findings */}
            <div style={blockStyle}>
              <Title headingLevel="h3" size="md">
                Findings
              </Title>
              {findings.length === 0 && <p>No finding.</p>}
              {findings.map((f) => (
                <Alert
                  key={f.id}
                  variant={f.severity}
                  title={f.title}
                  isInline
                  isPlain
                  style={{ marginTop: 'var(--pf-t--global--spacer--sm)' }}
                >
                  {f.detail}
                </Alert>
              ))}
            </div>

            {/* Per-component rollup */}
            <div style={blockStyle}>
              <Title headingLevel="h3" size="md">
                By component
              </Title>
              <Table aria-label="OpenStack components" variant="compact">
                <Thead>
                  <Tr>
                    <Th>Component</Th>
                    <Th>Ports</Th>
                    <Th>Encrypted</Th>
                    <Th>Without TLS</Th>
                    <Th>Accept TLS 1.2</Th>
                    <Th>ML-KEM</Th>
                  </Tr>
                </Thead>
                <Tbody>
                  {components.map((c) => (
                    <Tr key={c.component}>
                      <Td>{c.component}</Td>
                      <Td>{c.endpoints}</Td>
                      <Td>{c.encrypted}</Td>
                      <Td>{c.plaintext}</Td>
                      <Td>{c.acceptsTls12}</Td>
                      <Td>{c.pqReady}</Td>
                    </Tr>
                  ))}
                </Tbody>
              </Table>
            </div>

            {/* Every probed port */}
            <div style={blockStyle}>
              <Title headingLevel="h3" size="md">
                Ports
              </Title>
              <Table aria-label="OpenStack port probe results" variant="compact">
                <Thead>
                  <Tr>
                    <Th>Component</Th>
                    <Th>Endpoint</Th>
                    <Th>Purpose</Th>
                    <Th>Verdict</Th>
                    <Th>Negotiated</Th>
                    <Th>Certificate</Th>
                  </Tr>
                </Thead>
                <Tbody>
                  {ordered.map((e) => {
                    const weak = tls12CipherWeaknesses(e.tls12Cipher);
                    const expiry = expiryText(e.certNotAfter, now);
                    return (
                      <Tr key={e.id}>
                        <Td>{e.component}</Td>
                        <Td>
                          {e.name}:{e.port}
                          {!e.declared && (
                            <div style={noteStyle}>not declared by the Service</div>
                          )}
                        </Td>
                        <Td>{e.protocol}</Td>
                        <Td>{verdictLabel(e)}</Td>
                        <Td>
                          {e.tls13Cipher && <div>1.3: {e.tls13Cipher}</div>}
                          {e.tls12Cipher && (
                            <div>
                              1.2: {e.tls12Cipher}
                              {weak.length > 0 && (
                                <>
                                  {' '}
                                  <Label color="orange" isCompact>
                                    {weak.join(', ')}
                                  </Label>
                                </>
                              )}
                            </div>
                          )}
                          {(e.negotiatedGroup || e.keyExchange) && (
                            <div style={noteStyle}>
                              key exchange: {e.negotiatedGroup ?? e.keyExchange}
                            </div>
                          )}
                          {!e.tls13Cipher && !e.tls12Cipher && '—'}
                        </Td>
                        <Td>
                          {e.certKey ? (
                            <>
                              {e.certKey}
                              {e.certSignature ? `, ${e.certSignature}` : ''}
                              <div style={noteStyle}>
                                {[e.certIssuer, expiry].filter(Boolean).join(' — ')}
                              </div>
                            </>
                          ) : (
                            '—'
                          )}
                        </Td>
                      </Tr>
                    );
                  })}
                </Tbody>
              </Table>
            </div>
          </>
        )}

        {/* Derived: cert-manager Certificates */}
        {certificates.length > 0 && (
          <div style={blockStyle}>
            <Title headingLevel="h3" size="md">
              Certificates <DataSourceTag kind="derivable" />
            </Title>
            <p style={{ fontSize: 'var(--pf-t--global--font--size--sm)' }}>
              {certSummary.total} cert-manager certificates ({certSummary.authorities}{' '}
              authorities): {certSummary.byKey.map((k) => `${k.count} × ${k.key}`).join(', ')}.
              {certSummary.soonest && (
                <>
                  {' '}
                  Nearest expiry: {certSummary.soonest.name} in{' '}
                  {certSummary.soonest.daysRemaining} days.
                </>
              )}
            </p>
          </div>
        )}
        {data.certificatesState && data.certificatesState !== 'ok' && (
          <p style={{ ...noteStyle, ...blockStyle }}>
            Certificate objects could not be listed ({data.certificatesState}); the
            certificate details above come from the handshakes only.
          </p>
        )}

        {!scanning && !results.length && !error && !data.scan?.error && (
          <p style={blockStyle}>No OpenStack scan results yet — click Rescan OpenStack.</p>
        )}
      </CardBody>
    </Card>
  );
};
