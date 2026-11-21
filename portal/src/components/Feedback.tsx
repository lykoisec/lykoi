// SPDX-License-Identifier: AGPL-3.0-or-later
import { CircleAlert, CircleCheck, Info, X } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { Dialog, Heading, Modal, ModalOverlay } from "react-aria-components";

import { Button, IconButton } from "./Button";
import styles from "./Feedback.module.css";

// Toasts

export interface ToastMessage {
  tone: "success" | "error";
  /** Repeats the button's verb: "Incident acknowledged". */
  text: string;
  action?: { label: string; onAction: () => void };
}

const ToastContext = createContext<(message: ToastMessage) => void>(() => undefined);

export const useToast = () => useContext(ToastContext);

const SUCCESS_MS = 5000;

/** Bottom centre, one at a time, 5 s, paused on hover and focus. Errors stay until closed. */
export function ToastProvider({ children }: { children: ReactNode }) {
  const [toast, setToast] = useState<ToastMessage | null>(null);
  const [paused, setPaused] = useState(false);
  const show = useCallback((message: ToastMessage) => setToast(message), []);

  useEffect(() => {
    if (toast === null || toast.tone === "error" || paused) {
      return undefined;
    }
    const timer = window.setTimeout(() => setToast(null), SUCCESS_MS);
    return () => window.clearTimeout(timer);
  }, [toast, paused]);

  return (
    <ToastContext.Provider value={show}>
      {children}
      <div className={styles.toastRegion} role="region" aria-label="Notifications">
        <div role={toast?.tone === "error" ? "alert" : "status"}>
          {toast && (
            // Hover and focus only pause the timer; they are not an interaction of their own.
            // eslint-disable-next-line jsx-a11y/no-noninteractive-element-interactions
            <div
              role="group"
              aria-label="Notification"
              className={styles.toast}
              onMouseEnter={() => setPaused(true)}
              onMouseLeave={() => setPaused(false)}
              onFocus={() => setPaused(true)}
              onBlur={() => setPaused(false)}
            >
              <Toast message={toast} onClose={() => setToast(null)} />
            </div>
          )}
        </div>
      </div>
    </ToastContext.Provider>
  );
}

/** The toast itself, also used on its own in the components gallery. */
export function Toast({ message, onClose }: { message: ToastMessage; onClose: () => void }) {
  const Icon = message.tone === "error" ? CircleAlert : CircleCheck;
  return (
    <span className={`${styles.toastBody} ${styles[message.tone]}`}>
      <Icon aria-hidden size={18} strokeWidth={1.5} className={styles.toastIcon} />
      <span>{message.text}</span>
      {message.action && (
        <Button
          variant="quiet"
          onPress={() => {
            message.action?.onAction();
            onClose();
          }}
        >
          {message.action.label}
        </Button>
      )}
      {message.tone === "error" && (
        <IconButton label="Close" onPress={onClose}>
          <X size={16} strokeWidth={1.5} />
        </IconButton>
      )}
    </span>
  );
}

// Inline alert

/** A problem on this page that needs action: what, since when, what it stopped, how to fix it. */
export function InlineAlert({
  title,
  children,
  action,
  tone = "danger",
}: {
  title: string;
  children?: ReactNode;
  action?: ReactNode;
  /** "info" for a state to know about that is not a problem, such as a merge. */
  tone?: "danger" | "info";
}) {
  const Icon = tone === "info" ? Info : CircleAlert;
  return (
    <div
      className={`${styles.alert} ${tone === "info" ? styles.info : ""}`}
      role={tone === "info" ? "status" : "alert"}
    >
      <Icon aria-hidden size={18} strokeWidth={1.5} className={styles.alertIcon} />
      <div className={styles.alertText}>
        <span className={styles.alertTitle}>{title}</span>
        {children && <span className={styles.alertBody}>{children}</span>}
        {action && <div className={styles.alertAction}>{action}</div>}
      </div>
    </div>
  );
}

// Confirmation dialog

/**
 * Only for actions that cannot be undone or stop something. The title asks the question
 * with the object's name; the confirm button repeats the verb. Esc and the keep button close it.
 */
export function ConfirmDialog({
  isOpen,
  onOpenChange,
  title,
  children,
  keepLabel,
  confirmLabel,
  workingLabel,
  isWorking = false,
  onConfirm,
}: {
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  children: ReactNode;
  keepLabel: string;
  confirmLabel: string;
  workingLabel?: string;
  isWorking?: boolean;
  onConfirm: () => void;
}) {
  return (
    <ModalOverlay
      isOpen={isOpen}
      onOpenChange={onOpenChange}
      isDismissable={!isWorking}
      className={styles.overlay}
    >
      <Modal className={styles.modal}>
        <Dialog role="alertdialog" className={styles.dialog}>
          <Heading slot="title" className={styles.dialogTitle}>
            {title}
          </Heading>
          <div className={styles.dialogBody}>{children}</div>
          <div className={styles.dialogActions}>
            <Button variant="secondary" onPress={() => onOpenChange(false)} isDisabled={isWorking}>
              {keepLabel}
            </Button>
            <Button
              variant="danger"
              onPress={onConfirm}
              isWorking={isWorking}
              workingLabel={workingLabel}
            >
              {confirmLabel}
            </Button>
          </div>
        </Dialog>
      </Modal>
    </ModalOverlay>
  );
}
