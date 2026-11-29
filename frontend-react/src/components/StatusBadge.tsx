
interface StatusBadgeProps {
  label: string;
  type?: "success" | "warning" | "danger" | "neutral";
}

export default function StatusBadge({
  label,
  type = "neutral",
}: StatusBadgeProps) {
  return (
    <span className={`status-badge ${type}`}>
      <span className="badge-dot" />
      {label}
    </span>
  );
}
