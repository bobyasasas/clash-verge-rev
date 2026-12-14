import { useCallback, useRef } from 'react'

import { getPo0State } from '@/services/cmds'
import { useQuery } from '@/services/query-client'

export const po0StateQueryKey = ['getPo0State'] as const

export const usePo0State = () => {
  const {
    data: po0State,
    refetch,
    isFetching,
  } = useQuery({
    queryKey: po0StateQueryKey,
    queryFn: getPo0State,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    staleTime: 1000,
    refetchInterval: false,
  })

  const refetchRef = useRef(refetch)
  refetchRef.current = refetch
  const mutatePo0State = useCallback(async () => {
    await refetchRef.current()
  }, [])

  return {
    po0State,
    mutatePo0State,
    isLoading: isFetching,
  }
}
