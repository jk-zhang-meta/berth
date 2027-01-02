<template>
  <ChannelStatusProbeView v-if="isProbeMode" />
  <ChannelStatusPassiveView v-else />
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { isChannelMonitorProbeMode } from '@/utils/featureFlags'
import ChannelStatusProbeView from './ChannelStatusProbeView.vue'
import ChannelStatusPassiveView from './ChannelStatusPassiveView.vue'

const isProbeMode = computed(() => isChannelMonitorProbeMode())
</script>
