resource "keystile_agent_vault_access" "bot_main" {
  agent = keystile_agent.bot.name
  vault = keystile_vault.main.name
}
