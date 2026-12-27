import { useEffect, useId, useRef, useState } from 'react';
import { Button } from './ui';

// What changes how a request is shown or sent. The panel stays in the page while it is closed, so its
// switches keep their state and their ids.
const RequestOptions = ({ children }) => {
  const [open, setOpen] = useState(false);
  const rootRef = useRef(null);
  const buttonRef = useRef(null);
  const panelId = useId();

  useEffect(() => {
    if (!open) return undefined;
    const onPointerDown = (event) => {
      if (rootRef.current && !rootRef.current.contains(event.target)) setOpen(false);
    };
    const onKeyDown = (event) => {
      if (event.key !== 'Escape') return;
      event.preventDefault();
      event.stopPropagation();
      setOpen(false);
      if (buttonRef.current) buttonRef.current.focus();
    };
    document.addEventListener('pointerdown', onPointerDown);
    // In the capture phase, because the window itself closes on an Escape that reaches the page.
    document.addEventListener('keydown', onKeyDown, true);
    return () => {
      document.removeEventListener('pointerdown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown, true);
    };
  }, [open]);

  return (
    <div ref={rootRef} className="af-popover-anchor">
      <Button
        ref={buttonRef}
        tier="secondary"
        size="sm"
        icon="bi-sliders"
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((was) => !was)}
      >
        Options
      </Button>
      <div id={panelId} role="dialog" aria-label="Options" className="af-rq-options" hidden={!open}>
        {children}
      </div>
    </div>
  );
};

export default RequestOptions;
