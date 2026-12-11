import { EmptyState, LinkButton } from "@/components/ui";

export default function NotFound() {
  return (
    <EmptyState title="Page not found" action={<LinkButton href="/">Back to overview</LinkButton>}>
      The page you requested does not exist.
    </EmptyState>
  );
}
