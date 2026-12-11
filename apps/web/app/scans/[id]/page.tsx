import { ScanDetailView } from "@/components/ScanDetailView";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <ScanDetailView id={id} />;
}
