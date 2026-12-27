import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AppModal,
  Button,
  Callout,
  DataTable,
  PickerTable,
  SegmentedControl,
} from '../components/ui';
import { formatBytes, formatCount } from '../utils/formatters';
import { COMMON_TLDS, parseBurpScope, parseHackerOneCsv } from '../utils/scopeImport';

const EMPTY_REVIEW = { skipped: [], notes: [] };

const SKIPPED_COLUMNS = [
  { key: 'name', label: 'Entry', type: 'text', mono: true },
  { key: 'reason', label: 'Why', type: 'text' },
];

function Stepper({ step }) {
  const steps = [
    { id: 1, label: 'Choose file' },
    { id: 2, label: 'Review' },
  ];
  return (
    <ol className="af-stepper" aria-label="Import progress">
      {steps.map((s, idx) => {
        const done = step > s.id;
        const active = step === s.id;
        return (
          <React.Fragment key={s.id}>
            <li
              className={`af-stepper-item${active ? ' is-active' : ''}${done ? ' is-done' : ''}`}
              aria-current={active ? 'step' : undefined}
            >
              <span className="af-stepper-num">
                {done ? <i className="bi bi-check2" aria-hidden="true" /> : s.id}
              </span>
              <span>{s.label}</span>
            </li>
            {idx < steps.length - 1 && (
              <li className="af-stepper-sep" aria-hidden="true">/</li>
            )}
          </React.Fragment>
        );
      })}
    </ol>
  );
}

export default function ConfigUploadModal({
  show,
  handleClose,
  onHide,
  onSuccess,
  initialFileType = 'burp',
  showBackButton = false,
  onBackClick = null,
}) {
  const closeFn = onHide || handleClose;

  const [fileType, setFileType] = useState(initialFileType || 'burp');
  const [selectedFile, setSelectedFile] = useState(null);
  const [isUploading, setIsUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState(null);
  const [error, setError] = useState('');
  const [isDragOver, setIsDragOver] = useState(false);
  const [step, setStep] = useState(1);
  const [parsedTargets, setParsedTargets] = useState([]);
  const [selectedTargets, setSelectedTargets] = useState(() => new Set());
  const [review, setReview] = useState(EMPTY_REVIEW);
  const fileInputRef = useRef(null);

  useEffect(() => {
    if (show) {
      setFileType(initialFileType || 'burp');
    }
  }, [show, initialFileType]);

  const handleReset = () => {
    setSelectedFile(null);
    setError('');
    setUploadResult(null);
    setIsDragOver(false);
    setStep(1);
    setParsedTargets([]);
    setSelectedTargets(new Set());
    setReview(EMPTY_REVIEW);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleModalClose = () => {
    if (isUploading) return;
    handleReset();
    setFileType(initialFileType || 'burp');
    closeFn?.();
  };

  const handleFileSelection = (file) => {
    setError('');
    setUploadResult(null);
    if (!file) return;
    if (fileType === 'burp' && !file.name.endsWith('.json')) {
      setError('Select a JSON file for Burp configuration.');
      setSelectedFile(null);
      return;
    }
    if (fileType === 'csv' && !file.name.endsWith('.csv')) {
      setError('Select a CSV file.');
      setSelectedFile(null);
      return;
    }
    if (file.size > 50 * 1024 * 1024) {
      setError('File is too large. Maximum size is 50 MB.');
      setSelectedFile(null);
      return;
    }
    setSelectedFile(file);
  };

  const handleParseFile = async () => {
    if (!selectedFile) return;
    setIsUploading(true);
    setError('');
    setUploadResult(null);
    try {
      const content = await selectedFile.text();
      const { targets, skipped, notes } =
        fileType === 'burp' ? parseBurpScope(JSON.parse(content)) : parseHackerOneCsv(content);
      if (targets.length === 0 && skipped.length === 0) {
        throw new Error('no scope targets found in this file.');
      }
      const withIds = targets.map((t, idx) => ({ ...t, id: `target-${idx}` }));
      setParsedTargets(withIds);
      setSelectedTargets(new Set(withIds.map((t) => t.id)));
      setReview({ skipped: skipped.map((entry, idx) => ({ ...entry, id: `skipped-${idx}` })), notes });
      setStep(2);
    } catch (err) {
      setError(`Could not parse file: ${err.message}`);
    } finally {
      setIsUploading(false);
    }
  };

  const handleConfirmImport = async () => {
    const targetsToImport = parsedTargets.filter((t) => selectedTargets.has(t.id));
    if (targetsToImport.length === 0) return;

    setIsUploading(true);
    setError('');
    setUploadResult(null);

    try {
      let successCount = 0;
      let failCount = 0;
      let existingCount = 0;
      const errors = [];

      for (const target of targetsToImport) {
        try {
          const { id, original, ...payload } = target;
          // eslint-disable-next-line no-await-in-loop
          const response = await fetch('/api/scopetarget/add', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          if (response.ok) {
            successCount += 1;
          } else if (response.status === 409) {
            existingCount += 1;
          } else {
            failCount += 1;
            // eslint-disable-next-line no-await-in-loop
            errors.push(`${target.scope_target}: ${(await response.text()) || response.status}`);
          }
        } catch (err) {
          failCount += 1;
          errors.push(`${target.scope_target}: ${err.message}`);
        }
      }

      setUploadResult({
        total: targetsToImport.length,
        success: successCount,
        existing: existingCount,
        failed: failCount,
        errors: errors.slice(0, 5),
      });
      setStep(1);
      setSelectedFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      onSuccess?.({ imported_targets: successCount });
    } catch (err) {
      setError(`Import failed: ${err.message}`);
    } finally {
      setIsUploading(false);
    }
  };

  const reviewColumns = useMemo(
    () => [
      { key: 'scope_target', label: 'Scope target', type: 'text', mono: true },
      {
        key: 'type',
        label: 'Type',
        render: (t) => (
          <div className="af-a5-inline">
            <span className="af-a5-tag">{t.type}</span>
            {t.original && (
              <span className="af-a5-hint" title={`Expanded from ${t.original}`}>
                from {t.original}
              </span>
            )}
          </div>
        ),
      },
    ],
    []
  );

  const selectedCount = selectedTargets.size;
  const targetWord = selectedCount === 1 ? 'target' : 'targets';
  const footerMeta =
    step === 2
      ? `${formatCount(selectedCount)} of ${formatCount(parsedTargets.length)} selected`
      : selectedFile
        ? formatBytes(selectedFile.size)
        : 'HackerOne Burp JSON or CSV';

  return (
    <AppModal
      show={show}
      onHide={handleModalClose}
      size="lg"
      title="Upload scope"
      lead="Import scope targets from a HackerOne Burp JSON or CSV export."
      tools={<Stepper step={step} />}
      footerMeta={footerMeta}
      footerActions={
        step === 2 ? (
          <>
            <Button
              tier="primary"
              size="lg"
              busy={isUploading}
              busyLabel="Importing…"
              disabled={selectedCount === 0 || isUploading}
              onClick={handleConfirmImport}
            >
              Import {formatCount(selectedCount)} {targetWord}
            </Button>
            <Button
              tier="secondary"
              size="lg"
              disabled={isUploading}
              onClick={() => {
                setStep(1);
                setParsedTargets([]);
                setSelectedTargets(new Set());
              }}
            >
              Back
            </Button>
            <Button tier="link" size="lg" disabled={isUploading} onClick={handleModalClose}>
              Cancel
            </Button>
          </>
        ) : (
          <>
            <Button
              tier="primary"
              size="lg"
              busy={isUploading}
              busyLabel="Parsing…"
              disabled={!selectedFile || isUploading}
              onClick={handleParseFile}
            >
              Parse and review
            </Button>
            {showBackButton && onBackClick && (
              <Button tier="secondary" size="lg" disabled={isUploading} onClick={onBackClick}>
                Back
              </Button>
            )}
            <Button tier="link" size="lg" disabled={isUploading} onClick={handleModalClose}>
              Cancel
            </Button>
          </>
        )
      }
    >
      <div className="af-form-stack">
        {uploadResult && (
          <Callout tone={uploadResult.failed > 0 ? 'warning' : 'success'} compact>
            <strong>Import complete.</strong> Imported {uploadResult.success} of {uploadResult.total}{' '}
            targets.
            {uploadResult.existing > 0 && ` Already added: ${uploadResult.existing}.`}
            {uploadResult.errors.length > 0 && (
              <ul className="af-drawer-md-list mt-1 mb-0">
                {uploadResult.errors.map((e, idx) => (
                  <li key={idx}>{e}</li>
                ))}
              </ul>
            )}
          </Callout>
        )}

        {step === 1 ? (
          <>
            <SegmentedControl
              label="File format"
              value={fileType}
              onChange={(next) => {
                setFileType(next);
                handleReset();
              }}
              options={[
                { value: 'burp', label: 'Burp JSON' },
                { value: 'csv', label: 'HackerOne CSV' },
              ]}
            />

            <div
              role="button"
              tabIndex={0}
              className={`af-dropzone${isDragOver ? ' is-dragover' : ''}${selectedFile ? ' has-file' : ''}`}
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragOver(true);
              }}
              onDragLeave={(e) => {
                e.preventDefault();
                setIsDragOver(false);
              }}
              onDrop={(e) => {
                e.preventDefault();
                setIsDragOver(false);
                if (e.dataTransfer.files?.length > 0) {
                  handleFileSelection(e.dataTransfer.files[0]);
                }
              }}
              onClick={() => fileInputRef.current?.click()}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
            >
              <i
                className={`bi ${selectedFile ? 'bi-check-circle' : 'bi-file-earmark-arrow-up'}`}
                style={{ fontSize: 'var(--font-size-20)' }}
                aria-hidden="true"
              />
              {selectedFile ? (
                <>
                  <strong>{selectedFile.name}</strong>
                  <div className="af-a5-inline">
                    <span className="af-a5-muted">{formatBytes(selectedFile.size)}</span>
                    <Button
                      tier="link"
                      size="sm"
                      disabled={isUploading}
                      onClick={(e) => {
                        e.stopPropagation();
                        handleReset();
                      }}
                    >
                      Clear
                    </Button>
                  </div>
                </>
              ) : (
                <>
                  <strong>
                    {isDragOver
                      ? `Drop your ${fileType === 'burp' ? 'JSON' : 'CSV'} file here`
                      : `Select or drag a ${fileType === 'burp' ? 'Burp JSON' : 'HackerOne CSV'} file`}
                  </strong>
                  <span className="af-a5-hint">
                    {fileType === 'burp'
                      ? 'Burp Suite target scope JSON (maximum 50 MB).'
                      : 'CSV with identifier and asset_type columns (maximum 50 MB).'}
                  </span>
                </>
              )}
            </div>

            <input
              ref={fileInputRef}
              type="file"
              accept={fileType === 'burp' ? '.json' : '.csv'}
              style={{ display: 'none' }}
              onChange={(e) => handleFileSelection(e.target.files?.[0] || null)}
            />
          </>
        ) : (
          <>
            {review.notes.map((note) => (
              <Callout key={note} tone="warning" compact>{note}</Callout>
            ))}
            {review.skipped.some((entry) => entry.covered) && (
              <Callout tone="warning" compact>
                Some entries that are out of scope are still covered by a wildcard target below. Leave
                those hosts alone, or do not import the wildcard.
              </Callout>
            )}
            {parsedTargets.some((t) => t.original) && (
              <Callout tone="info" compact>
                TLD wildcards (*.domain.*) were expanded to common TLDs: {COMMON_TLDS.join(', ')}.
              </Callout>
            )}
            <PickerTable
              tableId="config-upload-review"
              noun={{ one: 'target', many: 'targets' }}
              rows={parsedTargets}
              columns={reviewColumns}
              rowKey={(t) => t.id}
              selection={selectedTargets}
              onSelectionChange={setSelectedTargets}
              searchPlaceholder="Filter parsed targets…"
              maxHeight="44vh"
            />
            {review.skipped.length > 0 && (
              <section className="af-form-stack" aria-label="Not imported">
                <strong>Not imported ({formatCount(review.skipped.length)})</strong>
                <DataTable
                  tableId="config-upload-skipped"
                  noun={{ one: 'entry', many: 'entries' }}
                  rows={review.skipped}
                  columns={SKIPPED_COLUMNS}
                  rowKey={(entry) => entry.id}
                  maxHeight="30vh"
                />
              </section>
            )}
          </>
        )}

        {error && <Callout tone="danger" compact>{error}</Callout>}
      </div>
    </AppModal>
  );
}
