interface ConfirmModalProps {
  title: string;
  message: string;
  confirmLabel?: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmModal(props: ConfirmModalProps) {
  return (
    <div class="backdrop center" style="z-index:100" onClick={props.onCancel}>
      <div class="modal sm" onClick={(e) => e.stopPropagation()}>
        <div class="modal-head">
          <div class="card-title">{props.title}</div>
          <button type="button" class="btn btn-sm btn-ghost" onClick={props.onCancel}>
            ✕
          </button>
        </div>
        <div class="modal-body">
          <div style="font-size:13.5px;line-height:1.5">{props.message}</div>
        </div>
        <div class="modal-foot">
          <button type="button" class="btn" onClick={props.onCancel}>
            Отмена
          </button>
          <button
            type="button"
            class={`btn ${props.danger ? "btn-danger" : "btn-primary"}`}
            onClick={props.onConfirm}
          >
            {props.confirmLabel || "Подтвердить"}
          </button>
        </div>
      </div>
    </div>
  );
}
