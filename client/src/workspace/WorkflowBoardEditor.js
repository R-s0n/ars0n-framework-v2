import React, { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  Controls,
  Handle,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useNodesState,
  useReactFlow,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import '../styles/workflowBoard.css';
import { Button } from '../components/ui';
import { useAuth } from '../contexts/AuthContext';
import { TOOL_NAMES } from '../data/toolNames';
import {
  LESSON_CATEGORY_LIST,
  categoryInfo,
  defaultCategoryForBase,
  isValidLessonCategory,
} from '../data/categories';
import { movableScanCardsForWorkflow } from './sections/cardRegistry';
import { generateUniqueStepId, MAX_MANUAL_NOTE_LEN } from './sections/customWorkflow';
import { toolFitsWorkflow } from './shared/customToolHelpers';
import OwnToolSettings from './shared/OwnToolSettings';
import {
  BOARD_NODE_WIDTH,
  addConnectionToRows,
  builtinCardTakesGives,
  canConnectSteps,
  canToolFitStep,
  collectBoardEdges,
  computeStepIO,
  computeTidyLayout,
  hasSavedBoardPositions,
  kindLabel,
  nextFreeBoardPosition,
  normalizeBoardKind,
  removeConnectionFromRows,
  resolveStepBoardTools,
} from './board/boardLayout';

// Never closer than the real size, or a single step fills the whole board.
const FIT_VIEW = { padding: 0.14, maxZoom: 1 };
const DRAG_MIME = 'application/x-ars0n-board-item';

const StepBoardNode = memo(function StepBoardNode({ id, data }) {
  const {
    step,
    tools,
    takesText,
    givesText,
    isOwnStep,
    isSelected,
    selectedToolKey,
    dropState, // null | 'fit' | 'dim'
    readOnly,
    onSelectStep,
    onSelectTool,
    onDropToolOnStep,
    onKeyboardMove,
    onKeyboardDelete,
  } = data;

  const nodeClass = [
    'af-board-node',
    isSelected ? 'is-selected' : '',
    dropState === 'fit' ? 'is-drop-fit' : '',
    dropState === 'dim' ? 'is-drop-dim' : '',
  ]
    .filter(Boolean)
    .join(' ');

  const handleKeyDown = (e) => {
    if (e.target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(e.target.tagName)) return;
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight' || e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      if (readOnly) return;
      e.preventDefault();
      e.stopPropagation();
      const delta = e.shiftKey ? 60 : 20;
      const dx = e.key === 'ArrowLeft' ? -delta : e.key === 'ArrowRight' ? delta : 0;
      const dy = e.key === 'ArrowUp' ? -delta : e.key === 'ArrowDown' ? delta : 0;
      onKeyboardMove?.(id, dx, dy);
      return;
    }
    if ((e.key === 'Delete' || e.key === 'Backspace') && e.target === e.currentTarget) {
      if (readOnly) return;
      e.preventDefault();
      e.stopPropagation();
      onKeyboardDelete?.(id);
    }
  };

  const handleDragOver = (e) => {
    if (readOnly) return;
    if (e.dataTransfer?.types?.includes(DRAG_MIME)) {
      e.preventDefault();
      e.stopPropagation();
      e.dataTransfer.dropEffect = dropState === 'dim' ? 'none' : 'copy';
    }
  };

  const handleDrop = (e) => {
    if (readOnly) return;
    const raw = e.dataTransfer?.getData(DRAG_MIME);
    if (!raw) return;
    try {
      const payload = JSON.parse(raw);
      if (payload?.dragKind === 'tool') {
        e.preventDefault();
        e.stopPropagation();
        onDropToolOnStep?.(payload, id);
      }
    } catch {
      // ignore invalid drag data
    }
  };

  return (
    <div
      className={nodeClass}
      role="group"
      tabIndex={0}
      aria-label={step.title || step.id}
      data-step-node={id}
      onKeyDown={handleKeyDown}
      onDragOver={handleDragOver}
      onDrop={handleDrop}
      onClick={(e) => {
        e.stopPropagation();
        onSelectStep?.(id);
      }}
    >
      <div className="af-board-node-head">
        <span className="af-board-node-title">{step.title || step.id}</span>
        {isOwnStep && <span className="af-ct-yours">Yours</span>}
      </div>

      <div className="af-board-node-io">
        <Handle
          type="target"
          position={Position.Left}
          id="in"
          className="af-board-handle is-in"
          aria-label={`Connect into ${step.title || step.id}`}
        />
        <span className="af-board-node-io-label">Takes</span>
        <span className="af-board-node-io-val">{takesText}</span>
      </div>

      <div className="af-board-node-tools">
        {tools.map((t) => {
          const hot = isSelected && selectedToolKey === t.key;
          return (
            <button
              key={t.key}
              type="button"
              className={`af-board-tool-row nodrag${hot ? ' is-selected' : ''}`}
              onClick={(e) => {
                e.stopPropagation();
                onSelectTool?.(id, t.key);
              }}
            >
              <span>{t.name}</span>
              {t.own && <span className="af-ct-yours">Yours</span>}
            </button>
          );
        })}
        {step.kind !== 'manual' && step.kind !== 'workflow' && (
          <div className="af-board-drop-slot">
            {dropState === 'fit' ? 'Drop it here' : 'Drop a tool here'}
          </div>
        )}
      </div>

      <div className="af-board-node-io is-gives">
        <span className="af-board-node-io-label">Gives</span>
        <span className="af-board-node-io-val">{givesText}</span>
        <Handle
          type="source"
          position={Position.Right}
          id="out"
          className="af-board-handle is-out"
          aria-label={`Connect from ${step.title || step.id}`}
        />
      </div>
    </div>
  );
});

const NODE_TYPES = { stepNode: StepBoardNode };

function BoardInner({
  baseKey,
  baseWf,
  rows,
  readOnly,
  customTools,
  customSteps,
  selectedId,
  onSelectId,
  onCommitRows,
  canUndo,
  canRedo,
  onUndo,
  onRedo,
  onResetPositions,
}) {
  const { isAdmin, customToolsEnabled } = useAuth();
  const rf = useReactFlow();
  const showWholeBoard = useCallback(() => {
    try {
      rf.fitView?.({ ...FIT_VIEW, duration: 220 });
    } catch {
      // ignore in jsdom
    }
  }, [rf]);
  const canvasWrapRef = useRef(null);

  const [libTab, setLibTab] = useState('steps'); // 'steps' | 'tools'
  const [libQuery, setLibQuery] = useState('');
  const [selectedToolKey, setSelectedToolKey] = useState(null);
  const [statusNote, setStatusNote] = useState('Pull a line from the dot at the bottom right of a step.');
  const [dragIntent, setDragIntent] = useState(null); // null | { kind: 'tool', item } | { kind: 'wire', fromId }
  const [connectToChoice, setConnectToChoice] = useState('');
  const [addToolChoice, setAddToolChoice] = useState('');

  const toolById = useMemo(
    () => new Map((customTools || []).map((t) => [t.id, t])),
    [customTools]
  );

  const enabledSteps = useMemo(() => rows.filter((r) => r.enabled), [rows]);
  const disabledBuiltInSteps = useMemo(
    () => rows.filter((r) => !r.enabled && String(r.kind || '') === ''),
    [rows]
  );

  const movedOutSet = useMemo(() => {
    const out = new Set();
    for (const s of enabledSteps) {
      for (const ck of s.moved_tools || []) out.add(ck);
    }
    return out;
  }, [enabledSteps]);

  const boardCtx = useMemo(
    () => ({ baseWf, toolById, movedOutSet }),
    [baseWf, toolById, movedOutSet]
  );

  const stepToolsById = useMemo(() => {
    const m = new Map();
    for (const s of enabledSteps) {
      m.set(s.id, resolveStepBoardTools(s, boardCtx));
    }
    return m;
  }, [enabledSteps, boardCtx]);

  const stepIOById = useMemo(() => {
    const m = new Map();
    for (const s of enabledSteps) {
      m.set(s.id, computeStepIO(s, boardCtx));
    }
    return m;
  }, [enabledSteps, boardCtx]);

  const toolCountById = useMemo(() => {
    const m = new Map();
    for (const [id, list] of stepToolsById.entries()) {
      m.set(id, list.length);
    }
    return m;
  }, [stepToolsById]);

  // Old workflows without saved positions receive an automatic in-memory Tidy up layout
  // WITHOUT mutating rows or marking the editor dirty until the user edits something.
  const autoLayoutPositions = useMemo(() => {
    if (hasSavedBoardPositions(enabledSteps)) return new Map();
    return computeTidyLayout(enabledSteps, toolCountById);
  }, [enabledSteps, toolCountById]);

  const effectivePosById = useMemo(() => {
    const m = new Map();
    for (const s of enabledSteps) {
      if (typeof s.x === 'number' && Number.isFinite(s.x) && typeof s.y === 'number' && Number.isFinite(s.y)) {
        m.set(s.id, { x: s.x, y: s.y });
      } else {
        m.set(s.id, autoLayoutPositions.get(s.id) || { x: 40, y: 40 });
      }
    }
    return m;
  }, [enabledSteps, autoLayoutPositions]);

  // A new step that wasn't dropped somewhere lands beside the others, which can be out of sight.
  const stepCountRef = useRef(enabledSteps.length);
  const droppedRef = useRef(false);
  useEffect(() => {
    const grew = enabledSteps.length > stepCountRef.current;
    stepCountRef.current = enabledSteps.length;
    const dropped = droppedRef.current;
    droppedRef.current = false;
    if (!grew || dropped) return undefined;
    const timer = setTimeout(showWholeBoard, 80);
    return () => clearTimeout(timer);
  }, [enabledSteps.length, showWholeBoard]);

  // Clear selectedToolKey if the step or tool disappeared.
  useEffect(() => {
    if (!selectedId || !selectedToolKey) return;
    const tools = stepToolsById.get(selectedId) || [];
    if (!tools.some((t) => t.key === selectedToolKey)) {
      setSelectedToolKey(null);
    }
  }, [selectedId, selectedToolKey, stepToolsById]);

  // Library items for the left sidebar.
  const libraryTools = useMemo(() => {
    const out = [];
    if (customToolsEnabled) {
      for (const ct of customTools || []) {
        if (!toolFitsWorkflow(ct, baseKey)) continue;
        const takes = normalizeBoardKind(ct.spec?.takes, baseKey);
        const gives = normalizeBoardKind(ct.spec?.gives, baseKey);
        out.push({
          id: `ct:${ct.id}`,
          dragKind: 'tool',
          kind: 'custom',
          toolId: ct.id,
          name: ct.spec?.name || ct.slug || 'Tool',
          sub: `${kindLabel(takes)} to ${kindLabel(gives).toLowerCase()}`,
          takes,
          gives,
          own: true,
        });
      }
    }
    for (const p of movableScanCardsForWorkflow(baseKey)) {
      const { takes, gives } = builtinCardTakesGives(p.id, baseKey);
      const name = (p.tool && TOOL_NAMES[p.tool]?.name) || p.title || p.id;
      out.push({
        id: `bi:${p.id}`,
        dragKind: 'tool',
        kind: 'builtin',
        cardKey: p.id,
        toolKey: p.tool,
        originSection: p.section,
        name,
        sub: `${kindLabel(takes)} to ${kindLabel(gives).toLowerCase()}`,
        takes,
        gives,
        own: false,
      });
    }
    return out;
  }, [customToolsEnabled, customTools, baseKey]);

  const librarySteps = useMemo(() => {
    const out = [];
    out.push({
      id: '__empty__',
      dragKind: 'step',
      stepKind: customToolsEnabled ? 'custom' : 'manual',
      name: 'Empty step',
      sub: 'Start from nothing',
      own: true,
    });
    if (customToolsEnabled) {
      for (const tmpl of customSteps || []) {
        const fittingTools = (tmpl.tools || []).filter((ref) => {
          const rec = toolById.get(ref.tool_id);
          return rec && toolFitsWorkflow(rec, baseKey);
        });
        if ((tmpl.tools || []).length > 0 && fittingTools.length === 0) continue;
        out.push({
          id: `tmpl:${tmpl.id}`,
          dragKind: 'step',
          stepKind: 'custom',
          name: tmpl.title || 'Custom step',
          note: tmpl.note || '',
          tools: fittingTools.map((t) => ({ tool_id: t.tool_id, settings: { ...(t.settings || {}) } })),
          sub: `${fittingTools.length} ${fittingTools.length === 1 ? 'tool' : 'tools'}`,
          own: true,
        });
      }
    }
    for (const row of disabledBuiltInSteps) {
      const baseSec = (baseWf?.sections || []).find((s) => s.id === row.id);
      const rawSummary = baseSec?.summary || '';
      const cleanSummary = rawSummary
        .replace(/\{\{section:([^}]+)\}\}/g, (_, refId) => {
          const refSec = (baseWf?.sections || []).find((s) => s.id === refId.trim());
          return refSec?.title || refId.trim();
        })
        .replace(/\{\{[^}]+\}\}/g, '')
        .replace(/\s+/g, ' ')
        .trim();
      out.push({
        id: `builtin:${row.id}`,
        dragKind: 'step',
        stepKind: 'enable-builtin',
        builtinId: row.id,
        name: row.title || baseSec?.title || row.id,
        sub: cleanSummary || 'Built-in step',
        own: false,
      });
    }
    return out;
  }, [customToolsEnabled, customSteps, toolById, baseKey, disabledBuiltInSteps, baseWf]);

  const filteredLibrary = useMemo(() => {
    const q = libQuery.trim().toLowerCase();
    const src = libTab === 'steps' ? librarySteps : libraryTools;
    if (!q) return src;
    return src.filter((i) => `${i.name} ${i.sub}`.toLowerCase().includes(q));
  }, [libQuery, libTab, librarySteps, libraryTools]);

  // ---- Mutators (all go through onCommitRows so Undo/Redo tracks every change) ----

  const handleAddStep = useCallback(
    (item, position = null) => {
      if (readOnly) return;
      if (enabledSteps.length >= 100 && item.stepKind !== 'enable-builtin') {
        setStatusNote('Workflow cannot exceed 100 steps.');
        return;
      }
      const spot = position || nextFreeBoardPosition(enabledSteps, effectivePosById);
      droppedRef.current = Boolean(position);
      const x = Math.max(-20000, Math.min(20000, Math.round(spot.x)));
      const y = Math.max(-20000, Math.min(20000, Math.round(spot.y)));

      if (item.stepKind === 'enable-builtin') {
        const next = rows.map((r) =>
          r.id === item.builtinId ? { ...r, enabled: true, parent: null, after: [], x, y } : r
        );
        onCommitRows(next);
        onSelectId(item.builtinId);
        setSelectedToolKey(null);
        setStatusNote(`${item.name} is on the board.`);
        return;
      }

      const usedIds = new Set(rows.map((r) => r.id));
      const newId = generateUniqueStepId(usedIds, item.name === 'Empty step' ? 'step' : item.name);
      const newStep = {
        id: newId,
        kind: item.stepKind === 'manual' ? 'manual' : 'custom',
        category: '',
        parent: null,
        after: [],
        x,
        y,
        title: item.name === 'Empty step' ? 'New step' : String(item.name || 'Custom step').slice(0, 36),
        note: item.note || '',
        off_tools: [],
        moved_tools: [],
        tools: Array.isArray(item.tools) ? item.tools : [],
        own_tools: [],
        workflow_id: null,
        enabled: true,
      };
      onCommitRows([...rows, newStep]);
      onSelectId(newId);
      setSelectedToolKey(null);
      setStatusNote(`${newStep.title} is on the board. Now connect it.`);
    },
    [readOnly, enabledSteps, effectivePosById, rows, onCommitRows, onSelectId]
  );

  const handleAddToolToStep = useCallback(
    (toolItem, targetStepId) => {
      if (readOnly) return;
      const targetStep = enabledSteps.find((s) => s.id === targetStepId);
      const check = canToolFitStep(toolItem, targetStep, boardCtx);
      if (!check.ok) {
        setStatusNote(check.reason);
        return;
      }

      let nextRows;
      let newSelToolKey = null;

      if (toolItem.kind === 'custom') {
        newSelToolKey = `ct:${toolItem.toolId}`;
        nextRows = rows.map((r) => {
          if (r.id !== targetStepId) return r;
          if (r.kind === 'custom') {
            return { ...r, tools: [...(r.tools || []), { tool_id: toolItem.toolId, settings: {} }] };
          }
          return { ...r, own_tools: [...(r.own_tools || []), { tool_id: toolItem.toolId, settings: {} }] };
        });
      } else {
        // Built-in movable kind:"scan" card: move it cleanly from its origin or prior step into targetStepId.
        const ck = toolItem.cardKey;
        const isNativeOrigin = targetStep.kind === '' && targetStep.id === toolItem.originSection;
        newSelToolKey = isNativeOrigin ? `bi:${ck}` : `mv:${ck}`;
        nextRows = rows.map((r) => {
          let nextMoved = (r.moved_tools || []).filter((k) => k !== ck);
          let nextOff = Array.isArray(r.off_tools) ? [...r.off_tools] : [];
          if (r.id === targetStepId) {
            if (isNativeOrigin) {
              nextOff = nextOff.filter((tk) => tk !== toolItem.toolKey);
            } else {
              nextMoved = [...nextMoved, ck];
            }
          } else if (r.kind === '' && r.id === toolItem.originSection && toolItem.toolKey) {
            if (!nextOff.includes(toolItem.toolKey)) nextOff.push(toolItem.toolKey);
          }
          return { ...r, moved_tools: nextMoved, off_tools: nextOff };
        });
      }

      onCommitRows(nextRows);
      onSelectId(targetStepId);
      setSelectedToolKey(newSelToolKey);
      setStatusNote(`${toolItem.name} added to ${targetStep.title}.`);
    },
    [readOnly, enabledSteps, boardCtx, rows, onCommitRows, onSelectId]
  );

  const handleRemoveToolFromStep = useCallback(
    (stepId, toolObj) => {
      if (readOnly || !toolObj) return;
      const step = enabledSteps.find((s) => s.id === stepId);
      if (!step) return;

      const nextRows = rows.map((r) => {
        if (r.id !== stepId) return r;
        if (toolObj.kind === 'custom') {
          if (r.kind === 'custom') {
            return { ...r, tools: (r.tools || []).filter((t) => t.tool_id !== toolObj.toolId) };
          }
          return { ...r, own_tools: (r.own_tools || []).filter((t) => t.tool_id !== toolObj.toolId) };
        }
        if (toolObj.kind === 'moved') {
          return { ...r, moved_tools: (r.moved_tools || []).filter((ck) => ck !== toolObj.cardKey) };
        }
        if (toolObj.kind === 'builtin' && toolObj.toolKey) {
          const prevOff = Array.isArray(r.off_tools) ? r.off_tools : [];
          if (!prevOff.includes(toolObj.toolKey)) {
            return { ...r, off_tools: [...prevOff, toolObj.toolKey] };
          }
        }
        return r;
      });
      onCommitRows(nextRows);
      setSelectedToolKey(null);
      setStatusNote(`${toolObj.name} taken out of ${step.title}.`);
    },
    [readOnly, enabledSteps, rows, onCommitRows]
  );

  const handleRemoveStep = useCallback(
    (stepId) => {
      if (readOnly) return;
      const step = enabledSteps.find((s) => s.id === stepId);
      if (!step) return;
      let nextRows;
      if (String(step.kind || '') === '') {
        // Built-in step turns off (keeps row available to re-enable) and clears connections pointing to it.
        nextRows = rows.map((r) => {
          if (r.id === stepId) {
            return { ...r, enabled: false, parent: null, after: [] };
          }
          const nextParent = r.parent === stepId ? null : r.parent;
          const nextAfter = (r.after || []).filter((a) => a !== stepId);
          return { ...r, parent: nextParent, after: nextAfter };
        });
      } else {
        nextRows = rows
          .filter((r) => r.id !== stepId)
          .map((r) => ({
            ...r,
            parent: r.parent === stepId ? null : r.parent,
            after: (r.after || []).filter((a) => a !== stepId),
          }));
      }
      onCommitRows(nextRows);
      if (selectedId === stepId) {
        onSelectId(null);
        setSelectedToolKey(null);
      }
      setStatusNote(`${step.title || step.id} removed.`);
    },
    [readOnly, enabledSteps, rows, onCommitRows, selectedId, onSelectId]
  );

  const handleConnect = useCallback(
    (fromId, toId) => {
      if (readOnly) return;
      const fromStep = enabledSteps.find((s) => s.id === fromId);
      const toStep = enabledSteps.find((s) => s.id === toId);
      const check = canConnectSteps(fromStep, toStep, enabledSteps, boardCtx);
      if (!check.ok) {
        setStatusNote(check.reason);
        return;
      }
      const nextRows = addConnectionToRows(rows, fromId, toId);
      onCommitRows(nextRows);
      onSelectId(toId);
      setSelectedToolKey(null);
      setStatusNote(`${fromStep.title} now feeds ${toStep.title}.`);
    },
    [readOnly, enabledSteps, boardCtx, rows, onCommitRows, onSelectId]
  );

  const handleDisconnect = useCallback(
    (fromId, toId) => {
      if (readOnly) return;
      const fromStep = enabledSteps.find((s) => s.id === fromId);
      const toStep = enabledSteps.find((s) => s.id === toId);
      const nextRows = removeConnectionFromRows(rows, fromId, toId);
      onCommitRows(nextRows);
      setStatusNote(`Removed line from ${fromStep?.title || fromId} to ${toStep?.title || toId}.`);
    },
    [readOnly, enabledSteps, rows, onCommitRows]
  );

  const handleMoveStepPosition = useCallback(
    (stepId, x, y, announce = false) => {
      if (readOnly) return;
      const cx = Math.max(-20000, Math.min(20000, Math.round(x)));
      const cy = Math.max(-20000, Math.min(20000, Math.round(y)));
      const nextRows = rows.map((r) => {
        if (!r.enabled) return r;
        if (r.id === stepId) return { ...r, x: cx, y: cy };
        // Preserve in-memory fallback positions for siblings so moving one node freezes the board cleanly.
        const pos = effectivePosById.get(r.id);
        return pos ? { ...r, x: Math.round(pos.x), y: Math.round(pos.y) } : r;
      });
      onCommitRows(nextRows);
      if (announce) {
        const st = enabledSteps.find((s) => s.id === stepId);
        setStatusNote(`Moved ${st?.title || stepId} to ${cx}, ${cy}.`);
      }
    },
    [readOnly, rows, effectivePosById, enabledSteps, onCommitRows]
  );

  const handleKeyboardMove = useCallback(
    (stepId, dx, dy) => {
      const cur = effectivePosById.get(stepId) || { x: 40, y: 40 };
      handleMoveStepPosition(stepId, cur.x + dx, cur.y + dy, true);
    },
    [effectivePosById, handleMoveStepPosition]
  );

  const handleTidyUp = useCallback(() => {
    if (readOnly) return;
    const layout = computeTidyLayout(enabledSteps, toolCountById);
    const nextRows = rows.map((r) => {
      if (!r.enabled) return r;
      const pos = layout.get(r.id);
      return pos ? { ...r, x: pos.x, y: pos.y } : r;
    });
    onCommitRows(nextRows);
    setStatusNote('Lined up from left to right.');
    showWholeBoard();
  }, [readOnly, enabledSteps, toolCountById, rows, onCommitRows, showWholeBoard]);

  // Keyboard shortcuts for Undo / Redo (Ctrl+Z, Ctrl+Shift+Z, Ctrl+Y).
  useEffect(() => {
    const onKey = (e) => {
      if (readOnly) return;
      if (e.target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(e.target.tagName)) return;
      const mod = e.ctrlKey || e.metaKey;
      if (!mod) return;
      const k = e.key.toLowerCase();
      if (k === 'z' && !e.shiftKey) {
        if (canUndo) {
          e.preventDefault();
          onUndo?.();
          setStatusNote('Undid last change.');
        }
      } else if ((k === 'z' && e.shiftKey) || k === 'y') {
        if (canRedo) {
          e.preventDefault();
          onRedo?.();
          setStatusNote('Redid change.');
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [readOnly, canUndo, canRedo, onUndo, onRedo]);

  // Build React Flow nodes and edges from draft rows.
  const rfNodes = useMemo(() => {
    const fromStep = dragIntent?.kind === 'wire'
      ? enabledSteps.find((s) => s.id === dragIntent.fromId)
      : null;

    return enabledSteps.map((step) => {
      const pos = effectivePosById.get(step.id) || { x: 40, y: 40 };
      const tools = stepToolsById.get(step.id) || [];
      const io = stepIOById.get(step.id) || { takes: null, gives: [] };

      let dropState = null;
      if (dragIntent?.kind === 'tool') {
        dropState = canToolFitStep(dragIntent.item, step, boardCtx).ok ? 'fit' : 'dim';
      } else if (dragIntent?.kind === 'wire' && fromStep) {
        if (step.id !== fromStep.id) {
          dropState = canConnectSteps(fromStep, step, enabledSteps, boardCtx).ok ? 'fit' : 'dim';
        }
      }

      return {
        id: step.id,
        type: 'stepNode',
        position: pos,
        draggable: !readOnly,
        selectable: true,
        style: { width: BOARD_NODE_WIDTH },
        data: {
          step,
          tools,
          takesText: kindLabel(io.takes),
          givesText: io.gives.length > 0 ? io.gives.map(kindLabel).join(', ') : 'Nothing yet',
          isOwnStep: step.kind === 'custom' || step.kind === 'manual',
          isSelected: selectedId === step.id,
          selectedToolKey,
          dropState,
          readOnly,
          onSelectStep: (sid) => {
            onSelectId(sid);
            setSelectedToolKey(null);
          },
          onSelectTool: (sid, tKey) => {
            onSelectId(sid);
            setSelectedToolKey(tKey);
          },
          onDropToolOnStep: (payload, sid) => {
            setDragIntent(null);
            handleAddToolToStep(payload, sid);
          },
          onKeyboardMove: handleKeyboardMove,
          onKeyboardDelete: handleRemoveStep,
        },
      };
    });
  }, [
    enabledSteps,
    effectivePosById,
    stepToolsById,
    stepIOById,
    dragIntent,
    boardCtx,
    readOnly,
    selectedId,
    selectedToolKey,
    onSelectId,
    handleAddToolToStep,
    handleKeyboardMove,
    handleRemoveStep,
  ]);

  // React Flow draws only the nodes it is given. While a step is dragged its place lives here, and the
  // rows get it once on drop.
  const [nodes, setNodes, onNodesChange] = useNodesState(rfNodes);
  useEffect(() => {
    setNodes((prev) => {
      const before = new Map(prev.map((n) => [n.id, n]));
      return rfNodes.map((n) => {
        const old = before.get(n.id);
        if (!old) return n;
        return {
          ...n,
          measured: old.measured,
          dragging: old.dragging,
          position: old.dragging ? old.position : n.position,
        };
      });
    });
  }, [rfNodes, setNodes]);

  const rfEdges = useMemo(() => {
    return collectBoardEdges(enabledSteps).map((e) => {
      const hot = e.from === selectedId || e.to === selectedId;
      return {
        id: `${e.from}>${e.to}`,
        source: e.from,
        sourceHandle: 'out',
        target: e.to,
        targetHandle: 'in',
        type: 'default',
        className: hot ? 'is-hot' : '',
        ariaLabel: `Connection from ${e.from} to ${e.to}`,
      };
    });
  }, [enabledSteps, selectedId]);

  const handleCanvasDragOver = (e) => {
    if (readOnly) return;
    if (e.dataTransfer?.types?.includes(DRAG_MIME)) {
      e.preventDefault();
      e.dataTransfer.dropEffect = 'copy';
    }
  };

  const handleCanvasDrop = (e) => {
    if (readOnly) return;
    const raw = e.dataTransfer?.getData(DRAG_MIME);
    setDragIntent(null);
    if (!raw) return;
    let payload;
    try {
      payload = JSON.parse(raw);
    } catch {
      return;
    }
    if (payload?.dragKind === 'step') {
      e.preventDefault();
      let pos = null;
      try {
        pos = rf.screenToFlowPosition({ x: e.clientX, y: e.clientY });
      } catch {
        pos = null;
      }
      handleAddStep(payload, pos);
    }
    // Dropping a tool on empty canvas (outside any fitting step) does nothing per BUILD.md section 8.
  };

  const selectedStep = useMemo(
    () => enabledSteps.find((s) => s.id === selectedId) || null,
    [enabledSteps, selectedId]
  );
  const selectedStepTools = useMemo(
    () => (selectedStep ? stepToolsById.get(selectedStep.id) || [] : []),
    [selectedStep, stepToolsById]
  );
  const selectedToolObj = useMemo(
    () => (selectedToolKey ? selectedStepTools.find((t) => t.key === selectedToolKey) || null : null),
    [selectedToolKey, selectedStepTools]
  );
  const selectedStepIO = useMemo(
    () => (selectedStep ? stepIOById.get(selectedStep.id) || { takes: null, gives: [] } : null),
    [selectedStep, stepIOById]
  );

  // Upstream sources that fit the selected step's Takes kind (for "Gets <kind> from" checkboxes).
  const upstreamCandidates = useMemo(() => {
    if (!selectedStep) return [];
    const curEdges = collectBoardEdges(enabledSteps);
    const activeIncoming = new Set(curEdges.filter((e) => e.to === selectedStep.id).map((e) => e.from));
    return enabledSteps.filter((cand) => {
      if (cand.id === selectedStep.id) return false;
      if (activeIncoming.has(cand.id)) return true;
      return canConnectSteps(cand, selectedStep, enabledSteps, boardCtx).ok;
    }).map((cand) => ({
      step: cand,
      connected: activeIncoming.has(cand.id),
    }));
  }, [selectedStep, enabledSteps, boardCtx]);

  // Downstream targets for keyboard "Connect to" control.
  const downstreamCandidates = useMemo(() => {
    if (!selectedStep) return [];
    return enabledSteps.filter((cand) => canConnectSteps(selectedStep, cand, enabledSteps, boardCtx).ok);
  }, [selectedStep, enabledSteps, boardCtx]);

  // Fitting library tools for keyboard "Add tool" control inside the Step inspector.
  const fittingToolsForSelected = useMemo(() => {
    if (!selectedStep) return [];
    return libraryTools.filter((t) => canToolFitStep(t, selectedStep, boardCtx).ok);
  }, [selectedStep, libraryTools, boardCtx]);

  const updateSelectedStepField = (patch) => {
    if (readOnly || !selectedStep) return;
    onCommitRows(
      rows.map((r) => (r.id === selectedStep.id ? { ...r, ...patch } : r)),
      `${selectedStep.id}/${Object.keys(patch).join()}`
    );
  };

  const updateCustomToolSetting = (toolId, key, val) => {
    if (readOnly || !selectedStep) return;
    onCommitRows(
      rows.map((r) => {
        if (r.id !== selectedStep.id) return r;
        const field = r.kind === 'custom' ? 'tools' : 'own_tools';
        return {
          ...r,
          [field]: (r[field] || []).map((ref) =>
            ref.tool_id === toolId ? { ...ref, settings: { ...(ref.settings || {}), [key]: val } } : ref
          ),
        };
      }),
      `${selectedStep.id}/${toolId}/${key}`
    );
  };

  return (
    <div className="af-board-shell" data-testid="workflow-board-editor">
      <div className="af-board-topbar">
        <p className="af-board-status" role="status" aria-live="polite" data-testid="board-status">
          {statusNote}
        </p>
        <div className="af-board-actions">
          <label className="visually-hidden" htmlFor="af-board-jump-step">Choose a step</label>
          <select
            id="af-board-jump-step"
            aria-label="Choose a step"
            className="af-ct-select"
            style={{ width: 'auto', minHeight: 34 }}
            value={selectedId || ''}
            onChange={(e) => {
              onSelectId(e.target.value || null);
              setSelectedToolKey(null);
            }}
          >
            <option value="">Choose a step...</option>
            {enabledSteps.map((s) => (
              <option key={s.id} value={s.id}>{s.title || s.id}</option>
            ))}
          </select>
          {!readOnly && (
            <>
              <Button
                tier="secondary"
                size="sm"
                disabled={!canUndo}
                onClick={() => {
                  onUndo?.();
                  setStatusNote('Undid last change.');
                }}
              >
                Undo
              </Button>
              <Button
                tier="secondary"
                size="sm"
                disabled={!canRedo}
                onClick={() => {
                  onRedo?.();
                  setStatusNote('Redid change.');
                }}
              >
                Redo
              </Button>
              <Button tier="secondary" size="sm" onClick={handleTidyUp}>
                Tidy up
              </Button>
              {onResetPositions && (
                <Button tier="secondary" size="sm" onClick={onResetPositions}>
                  Start over
                </Button>
              )}
            </>
          )}
        </div>
      </div>

      <div className="af-board-grid">
        {/* Left Sidebar: Steps & Tools library */}
        <aside className="af-board-lib" aria-label="Library">
          <div className="af-ct-tabs" role="tablist" aria-label="Board library">
            <button
              type="button"
              role="tab"
              aria-selected={libTab === 'steps'}
              className={`af-ct-tab${libTab === 'steps' ? ' is-active' : ''}`}
              onClick={() => setLibTab('steps')}
            >
              Steps
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={libTab === 'tools'}
              className={`af-ct-tab${libTab === 'tools' ? ' is-active' : ''}`}
              onClick={() => setLibTab('tools')}
            >
              Tools
            </button>
          </div>

          <label className="af-ct-field">
            Find
            <input
              type="search"
              className="af-ct-input"
              value={libQuery}
              onChange={(e) => setLibQuery(e.target.value)}
            />
          </label>

          <p className="af-ct-muted">
            {libTab === 'steps'
              ? 'Drag a step onto the board.'
              : 'Drag a tool into a step. Steps that can use it light up.'}
          </p>

          <div className="af-board-lib-list">
            {filteredLibrary.map((item) => (
              <button
                key={item.id}
                type="button"
                className="af-board-lib-item"
                draggable={!readOnly}
                disabled={readOnly}
                onDragStart={(e) => {
                  if (readOnly) return;
                  e.dataTransfer.setData(DRAG_MIME, JSON.stringify(item));
                  e.dataTransfer.effectAllowed = 'copy';
                  if (item.dragKind === 'tool') {
                    setDragIntent({ kind: 'tool', item });
                  }
                }}
                onDragEnd={() => setDragIntent(null)}
                onClick={() => {
                  if (item.dragKind === 'step') {
                    handleAddStep(item, null);
                  } else if (selectedStep) {
                    handleAddToolToStep(item, selectedStep.id);
                  } else {
                    setStatusNote('Select a step first, or drag this tool onto a step.');
                  }
                }}
              >
                <span className="af-board-lib-item-top">
                  <span>{item.name}</span>
                  {item.own && <span className="af-ct-yours">Yours</span>}
                </span>
                <span className="af-board-lib-item-sub">{item.sub}</span>
              </button>
            ))}
          </div>

          {customToolsEnabled && isAdmin && (
            <a href="#/library/add-tool" className="af-board-add-own-link">
              Add your own tool
            </a>
          )}
        </aside>

        {/* Center Canvas: React Flow */}
        <div
          ref={canvasWrapRef}
          className="af-board-canvas"
          onDragOver={handleCanvasDragOver}
          onDrop={handleCanvasDrop}
        >
          <ReactFlow
            nodes={nodes}
            edges={rfEdges}
            onNodesChange={onNodesChange}
            deleteKeyCode={null}
            selectionKeyCode={null}
            multiSelectionKeyCode={null}
            disableKeyboardA11y
            nodesFocusable={false}
            edgesFocusable={false}
            nodeTypes={NODE_TYPES}
            fitView
            fitViewOptions={FIT_VIEW}
            nodesDraggable={!readOnly}
            nodesConnectable={!readOnly}
            elementsSelectable
            onPaneClick={() => {
              onSelectId(null);
              setSelectedToolKey(null);
            }}
            onNodeDragStop={(_, node) => {
              if (!readOnly && node?.id && node?.position) {
                handleMoveStepPosition(node.id, node.position.x, node.position.y, false);
              }
            }}
            onConnectStart={(_, params) => {
              if (!readOnly && params?.nodeId && params?.handleType === 'source') {
                setDragIntent({ kind: 'wire', fromId: params.nodeId });
              }
            }}
            onConnect={(params) => {
              setDragIntent(null);
              if (!readOnly && params?.source && params?.target) {
                handleConnect(params.source, params.target);
              }
            }}
            onConnectEnd={() => setDragIntent(null)}
            onEdgeClick={(_, edge) => {
              if (readOnly) return;
              if (edge?.source && edge?.target) {
                handleDisconnect(edge.source, edge.target);
              }
            }}
          >
            <Background gap={20} size={1} />
            <Controls showInteractive={false} />
          </ReactFlow>
          {enabledSteps.length === 0 && (
            <div className="af-board-empty">
              <strong>This workflow has no steps yet</strong>
              <span>Click a step on the left, or drag it here.</span>
            </div>
          )}
        </div>

        {/* Right Details Inspector */}
        <aside className="af-board-inspector" aria-label="Details">
          {!selectedStep ? (
            <>
              <h2>Nothing selected</h2>
              <p className="af-ct-muted">
                Click a step or a tool to change it. Drag a step or a tool from the library onto the board.
              </p>
            </>
          ) : selectedToolObj ? (
            <>
              <div>
                <span className="af-board-inspector-kicker">{`Tool in ${selectedStep.title || selectedStep.id}`}</span>
                <h2>{selectedToolObj.name}</h2>
                {selectedToolObj.what && <p className="af-ct-muted mt-1">{selectedToolObj.what}</p>}
              </div>

              <div className="af-board-io-summary">
                <span>
                  <span className="af-board-node-io-label">Takes </span>
                  <strong>{kindLabel(selectedToolObj.takes)}</strong>
                </span>
                <span>
                  <span className="af-board-node-io-label">Gives </span>
                  <strong>{kindLabel(selectedToolObj.gives)}</strong>
                </span>
              </div>

              {selectedToolObj.kind === 'custom' && selectedToolObj.toolRecord && (
                <>
                  <OwnToolSettings
                    tool={selectedToolObj.toolRecord}
                    settings={selectedToolObj.settings}
                    readOnly={readOnly}
                    onChange={(key, val) => updateCustomToolSetting(selectedToolObj.toolId, key, val)}
                  />
                  {isAdmin && (
                    <a
                      href={`#/library/tools/${encodeURIComponent(selectedToolObj.toolId)}`}
                      className="af-inline-link"
                    >
                      Open this tool&apos;s definition
                    </a>
                  )}
                </>
              )}

              {!readOnly && selectedToolObj.removable && (
                <button
                  type="button"
                  className="af-board-link-btn"
                  onClick={() => handleRemoveToolFromStep(selectedStep.id, selectedToolObj)}
                >
                  Take it out of this step
                </button>
              )}
            </>
          ) : (
            <>
              <div>
                <span className="af-board-inspector-kicker">Step</span>
                <h2>{selectedStep.title || selectedStep.id}</h2>
              </div>

              <label className="af-ct-field">
                Name
                <input
                  type="text"
                  className="af-ct-input"
                  maxLength={36}
                  disabled={readOnly}
                  value={selectedStep.title || ''}
                  onChange={(e) => updateSelectedStepField({ title: e.target.value })}
                />
              </label>

              {(selectedStep.kind === 'custom' || selectedStep.kind === 'manual') && (() => {
                const effCat = isValidLessonCategory(selectedStep.category)
                  ? selectedStep.category
                  : defaultCategoryForBase(baseKey);
                const catMeta = categoryInfo(effCat);
                return (
                  <div className="d-flex flex-column gap-1">
                    <label className="af-ct-field">
                      Category
                      <select
                        aria-label="Category"
                        className="af-ct-select"
                        disabled={readOnly}
                        value={effCat}
                        onChange={(e) => updateSelectedStepField({ category: e.target.value })}
                      >
                        {LESSON_CATEGORY_LIST.map((c) => (
                          <option key={c.key} value={c.key}>{c.name}</option>
                        ))}
                      </select>
                    </label>
                    {catMeta && <span className="af-ct-muted">{catMeta.meaning}</span>}
                  </div>
                );
              })()}

              {(selectedStep.kind === 'custom' || selectedStep.kind === 'manual') && (
                <label className="af-ct-field">
                  Note
                  <textarea
                    rows={3}
                    className="af-ct-textarea"
                    maxLength={MAX_MANUAL_NOTE_LEN}
                    disabled={readOnly}
                    value={selectedStep.note || ''}
                    onChange={(e) => updateSelectedStepField({ note: e.target.value })}
                  />
                </label>
              )}

              {/* Incoming lines ("Gets <kind> from") */}
              <fieldset className="af-board-check-list">
                <legend>
                  {`Gets ${selectedStepIO?.takes ? kindLabel(selectedStepIO.takes).toLowerCase() : 'its input'} from`}
                </legend>
                {upstreamCandidates.length === 0 ? (
                  <span className="af-ct-muted">
                    {!selectedStepIO?.takes
                      ? 'Add a tool first. It decides what the step needs.'
                      : 'No step on the board gives this yet.'}
                  </span>
                ) : (
                  upstreamCandidates.map(({ step: src, connected }) => (
                    <label key={src.id} className="af-ct-radio-label">
                      <input
                        type="checkbox"
                        disabled={readOnly}
                        checked={connected}
                        onChange={() => {
                          if (connected) handleDisconnect(src.id, selectedStep.id);
                          else handleConnect(src.id, selectedStep.id);
                        }}
                      />
                      <span>{src.title || src.id}</span>
                    </label>
                  ))
                )}
              </fieldset>

              {/* Keyboard outgoing connection ("Connect to") */}
              {!readOnly && downstreamCandidates.length > 0 && (
                <div className="d-flex flex-column gap-2">
                  <label className="af-ct-field">
                    Connect to
                    <select
                      aria-label="Connect to"
                      className="af-ct-select"
                      value={connectToChoice}
                      onChange={(e) => setConnectToChoice(e.target.value)}
                    >
                      <option value="">Choose a step...</option>
                      {downstreamCandidates.map((dst) => (
                        <option key={dst.id} value={dst.id}>{dst.title || dst.id}</option>
                      ))}
                    </select>
                  </label>
                  <Button
                    tier="secondary"
                    size="sm"
                    disabled={!connectToChoice}
                    onClick={() => {
                      if (connectToChoice) {
                        handleConnect(selectedStep.id, connectToChoice);
                        setConnectToChoice('');
                      }
                    }}
                  >
                    Connect
                  </Button>
                </div>
              )}

              {/* Keyboard "Add tool" picker */}
              {!readOnly && selectedStep.kind !== 'manual' && selectedStep.kind !== 'workflow' && (
                <div className="d-flex flex-column gap-2">
                  <label className="af-ct-field">
                    Add tool
                    <select
                      aria-label="Add tool"
                      className="af-ct-select"
                      value={addToolChoice}
                      onChange={(e) => setAddToolChoice(e.target.value)}
                    >
                      <option value="">Choose a tool...</option>
                      {fittingToolsForSelected.map((t) => (
                        <option key={t.id} value={t.id}>{t.name}</option>
                      ))}
                    </select>
                  </label>
                  <Button
                    tier="secondary"
                    size="sm"
                    disabled={!addToolChoice}
                    onClick={() => {
                      const picked = fittingToolsForSelected.find((t) => t.id === addToolChoice);
                      if (picked) {
                        handleAddToolToStep(picked, selectedStep.id);
                        setAddToolChoice('');
                      }
                    }}
                  >
                    Add tool
                  </Button>
                </div>
              )}

              {!readOnly && (
                <p className="af-ct-muted">
                  Arrow keys move the focused step on the board. Delete removes it.
                </p>
              )}

              {!readOnly && (
                <button
                  type="button"
                  className="af-board-link-btn"
                  onClick={() => handleRemoveStep(selectedStep.id)}
                >
                  Remove this step
                </button>
              )}
            </>
          )}
        </aside>
      </div>
    </div>
  );
}

export default function WorkflowBoardEditor(props) {
  return (
    <ReactFlowProvider>
      <BoardInner {...props} />
    </ReactFlowProvider>
  );
}
