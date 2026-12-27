import { fetchForTarget } from './scanPolling';
const fetchConsolidatedNetworkRanges = async (activeTarget, setConsolidatedNetworkRanges, setConsolidatedNetworkRangesCount) => {
    if (!activeTarget || !activeTarget.id) {
        setConsolidatedNetworkRanges([]);
        setConsolidatedNetworkRangesCount(0);
        return;
    }

    try {
        const response = await fetchForTarget(
            activeTarget.id,
            `/api/consolidated-network-ranges/${activeTarget.id}`
        );

        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }

        const data = await response.json();
        setConsolidatedNetworkRanges(data.network_ranges || []);
        setConsolidatedNetworkRangesCount(data.count || 0);
    } catch (error) {
        console.error('Error fetching consolidated network ranges:', error);
    }
};

export default fetchConsolidatedNetworkRanges; 