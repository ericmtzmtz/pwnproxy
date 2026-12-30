/** @jsxImportSource preact */
import { useEffect, useState } from "preact/hooks";
import { useModalDialog } from "./useModalDialog";
import { BTN, BTN_PRIMARY, DIALOG_CLS, FIELD_LABEL_CLS, INPUT_CLS } from "./agentsUi";

const TITLE_ID = "agents-add-task-title";
const ROLE_LIST_ID = "agents-task-role-keys";

export interface AddTaskInput {
  title: string;
  role: string;
  host?: string;
  question?: string;
  budget?: number;
  priority: number;
}

export interface AddTaskDialogProps {
  open: boolean;
  onClose: () => void;
  roleKeys: string[];
  /** Returns null on success or an error message to show inside the dialog. */
  submit: (input: AddTaskInput) => Promise<string | null>;
}

/** «Add task» dialog: the board's write form, same fields the inline form had. */
export function AddTaskDialog({ open, onClose, roleKeys, submit }: AddTaskDialogProps) {
  const dialogRef = useModalDialog(open, onClose);
  const [title, setTitle] = useState("");
  const [role, setRole] = useState("");
  const [host, setHost] = useState("");
  const [question, setQuestion] = useState("");
  const [budget, setBudget] = useState("");
  const [priority, setPriority] = useState("50");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) setError(null);
  }, [open]);

  const onSubmit = async (event: Event): Promise<void> => {
    event.preventDefault();
    if (busy) return;
    if (!title.trim() || !role.trim()) {
      setError("Title and role are required.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const parsedBudget = Number(budget);
      const message = await submit({
        title: title.trim(),
        role: role.trim(),
        ...(host.trim() ? { host: host.trim() } : {}),
        ...(question.trim() ? { question: question.trim() } : {}),
        ...(budget !== "" && Number.isFinite(parsedBudget) ? { budget: parsedBudget } : {}),
        priority: Number(priority) || 50,
      });
      if (message !== null) {
        setError(message);
        return;
      }
      setTitle("");
      setRole("");
      setHost("");
      setQuestion("");
      setBudget("");
      setPriority("50");
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <dialog ref={dialogRef} aria-labelledby={TITLE_ID} class={DIALOG_CLS}>
      <h2 id={TITLE_ID} class="text-sm font-semibold text-neutral-50">
        Add task
      </h2>
      <form onSubmit={onSubmit} class="mt-3 space-y-2.5">
        <label class={FIELD_LABEL_CLS} for="agents-task-title">
          Title
          <input
            id="agents-task-title"
            type="text"
            required
            maxLength={300}
            value={title}
            onInput={(event) => setTitle(event.currentTarget.value)}
            class={`${INPUT_CLS} mt-1`}
          />
        </label>
        <label class={FIELD_LABEL_CLS} for="agents-task-role">
          Role
          <input
            id="agents-task-role"
            type="text"
            required
            list={ROLE_LIST_ID}
            value={role}
            onInput={(event) => setRole(event.currentTarget.value)}
            class={`${INPUT_CLS} mt-1`}
          />
          <datalist id={ROLE_LIST_ID}>
            {roleKeys.map((key) => (
              <option key={key} value={key} />
            ))}
          </datalist>
        </label>
        <label class={FIELD_LABEL_CLS} for="agents-task-host">
          Host (optional)
          <input
            id="agents-task-host"
            type="text"
            value={host}
            onInput={(event) => setHost(event.currentTarget.value)}
            class={`${INPUT_CLS} mt-1`}
          />
        </label>
        <label class={FIELD_LABEL_CLS} for="agents-task-question">
          Question (optional)
          <textarea
            id="agents-task-question"
            rows={2}
            value={question}
            onInput={(event) => setQuestion(event.currentTarget.value)}
            class={`${INPUT_CLS} mt-1`}
          />
        </label>
        <div class="grid grid-cols-2 gap-2">
          <label class={FIELD_LABEL_CLS} for="agents-task-budget">
            Budget (optional)
            <input
              id="agents-task-budget"
              type="number"
              min={0}
              value={budget}
              onInput={(event) => setBudget(event.currentTarget.value)}
              class={`${INPUT_CLS} mt-1`}
            />
          </label>
          <label class={FIELD_LABEL_CLS} for="agents-task-priority">
            Priority
            <input
              id="agents-task-priority"
              type="number"
              min={0}
              value={priority}
              onInput={(event) => setPriority(event.currentTarget.value)}
              class={`${INPUT_CLS} mt-1`}
            />
          </label>
        </div>
        {error !== null && (
          <p
            role="alert"
            class="break-words rounded-md border border-danger-800 bg-danger-900/20 px-3 py-2 text-xs text-danger-300"
          >
            {error}
          </p>
        )}
        <div class="flex justify-end gap-2 pt-1">
          <button type="button" class={BTN} onClick={onClose}>
            Cancel
          </button>
          <button type="submit" class={BTN_PRIMARY} disabled={busy}>
            {busy ? "Adding…" : "Add task"}
          </button>
        </div>
      </form>
    </dialog>
  );
}
