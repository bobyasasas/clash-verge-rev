import { useCallback, useMemo, useRef } from 'react'

import { getRuleProfiles } from '@/services/cmds'
import { useQuery } from '@/services/query-client'

export const ruleProfilesQueryKey = ['getRuleProfiles'] as const

export const useRuleProfiles = () => {
  const {
    data: ruleProfiles,
    refetch,
    isFetching,
  } = useQuery({
    queryKey: ruleProfilesQueryKey,
    queryFn: getRuleProfiles,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    staleTime: 500,
    refetchInterval: false,
  })

  const refetchRef = useRef(refetch)
  refetchRef.current = refetch
  const mutateRuleProfiles = useCallback(async () => {
    await refetchRef.current()
  }, [])

  const activeRuleProfile = useMemo(() => {
    const current = ruleProfiles?.current
    if (!current) return null
    return ruleProfiles?.items.find((item) => item.uid === current) ?? null
  }, [ruleProfiles])

  return {
    ruleProfiles,
    activeRuleProfile,
    mutateRuleProfiles,
    isLoading: isFetching,
  }
}
