/**
 * FipsCard — cluster FIPS mode and its interplay with hybrid key exchange.
 *
 * Headline from the node agents when they report (the node kernel's own
 * flag: observed), otherwise from the rendered MachineConfig
 * (configured). The card never turns missing data into "not FIPS": with
 * neither signal it says "not detected", and nodes that did not report
 * — or whose MachineConfig the viewer could not read — are counted out
 * loud. Under FIPS, hybrid groups use NIST curves
 * instead of X25519MLKEM768 — ties to RFE-10248 (FIPS-compliant hybrid
 * KEM groups).
 */

import React from 'react';
import { Card, CardBody, CardTitle, Flex, FlexItem, Label } from '@patternfly/react-core';
import type { FipsSummary } from '@/models/types';
import { DataSourceTag } from '../DataSourceTag';

const smallText: React.CSSProperties = {
  fontSize: 'var(--pf-t--global--font--size--xs)',
  color: 'var(--pf-t--global--color--200)',
};

const plural = (n: number) => `${n} node${n !== 1 ? 's' : ''}`;

function headline(summary: FipsSummary): {
  text: string;
  color: 'green' | 'blue' | 'orange' | 'grey';
} {
  if (summary.source === 'none' || summary.state === 'unknown') {
    return { text: 'FIPS mode: not detected', color: 'grey' };
  }
  const suffix = summary.source === 'configured' ? ' (configured)' : '';
  switch (summary.state) {
    case 'enabled':
      return { text: `FIPS mode: enabled${suffix}`, color: 'green' };
    case 'disabled':
      return { text: `FIPS mode: disabled${suffix}`, color: 'blue' };
    default:
      return { text: `FIPS mode: mixed${suffix}`, color: 'orange' };
  }
}

function provenance(summary: FipsSummary): string {
  if (summary.source === 'observed') {
    const silent = summary.totalNodes - summary.reportingNodes;
    return (
      `Kernel FIPS flag on in ${summary.enabledNodes} of ${plural(summary.reportingNodes)} ` +
      '(read on each node by the node agent)' +
      (silent > 0 ? ` · ${plural(silent)} not reporting` : '') +
      '.'
    );
  }
  if (summary.source === 'configured') {
    const silent = summary.totalNodes - summary.reportingNodes;
    return (
      `MachineConfig sets fips for ${summary.enabledNodes} of ${plural(summary.reportingNodes)}` +
      (silent > 0 ? ` · config not readable on ${plural(silent)}` : '') +
      '. Configured value only — deploy the node agent to read the kernel flag on each node.'
    );
  }
  return 'No signal: node agent not deployed and MachineConfig not readable.';
}

export const FipsCard: React.FC<{ summary: FipsSummary }> = ({ summary }) => {
  const head = headline(summary);
  return (
    <Card isCompact>
      <CardTitle>
        <Flex alignItems={{ default: 'alignItemsCenter' }} gap={{ default: 'gapSm' }}>
          <FlexItem>FIPS</FlexItem>
          <FlexItem>
            <DataSourceTag
              kind={summary.source === 'observed' ? 'available-today' : 'derivable'}
            />
          </FlexItem>
        </Flex>
      </CardTitle>
      <CardBody>
        <div>
          <Label color={head.color} isCompact>
            {head.text}
          </Label>
        </div>
        {summary.mismatchedNodes.length > 0 && (
          <div style={{ marginTop: 'var(--pf-t--global--spacer--xs)' }}>
            <Label color="red" isCompact>
              Kernel flag contradicts MachineConfig on{' '}
              {plural(summary.mismatchedNodes.length)}
            </Label>
            <div style={smallText}>{summary.mismatchedNodes.join(', ')}</div>
          </div>
        )}
        <div
          style={{
            marginTop: 'var(--pf-t--global--spacer--xs)',
            fontSize: 'var(--pf-t--global--font--size--sm)',
          }}
        >
          In FIPS mode, hybrid groups use NIST curves
          (SecP256r1MLKEM768 / SecP384r1MLKEM1024) instead of
          X25519MLKEM768.
        </div>
        <div style={smallText}>{provenance(summary)}</div>
      </CardBody>
    </Card>
  );
};
