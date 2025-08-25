# -*- coding: utf-8 -*-

import csv
import json
import threading
import time
from argparse import ArgumentParser

import requests
from flask import Flask, jsonify, request

MAX_PREFIX = 8  # não permitir sumarizações absurdas (ex.: /7, /6...). ajuste se desejar


def ip_to_int(ip_str):
    parts = [int(p) for p in ip_str.split('.')]
    return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]


def int_to_ip(i):
    return f"{(i >> 24) & 0xff}.{(i >> 16) & 0xff}.{(i >> 8) & 0xff}.{i & 0xff}"


def parse_network(network_str):
    """Retorna (network_int, prefix) a partir de '10.0.1.0/24'"""
    ip_part, prefix = network_str.split('/')
    return ip_to_int(ip_part), int(prefix)


def network_str(network_int, prefix):
    return f"{int_to_ip(network_int)}/{prefix}"


def network_mask(prefix):
    """Máscara em inteiro para um prefixo."""
    return (0xffffffff << (32 - prefix)) & 0xffffffff


def network_base(ip_int, prefix):
    return ip_int & network_mask(prefix)


def can_merge(net_a_int, pref_a, net_b_int, pref_b):
    """Verifica se duas redes com mesmo prefix podem ser agregadas para prefix-1."""
    if pref_a != pref_b:
        return False
    if pref_a <= MAX_PREFIX:
        return False
    # se diferirem apenas no bit de ordem 32-pref
    diff = net_a_int ^ net_b_int
    # locais adjacentes devem diferir apenas no bit correspondente
    return diff == (1 << (32 - pref_a))


class Router:
    """
    Representa um roteador que executa o algoritmo de Vetor de Distância.
    """

    def __init__(self, my_address, neighbors, my_network, update_interval=10):
        """
        Inicializa o roteador.

        :param my_address: O endereço (ip:porta) deste roteador.
        :param neighbors: Um dicionário contendo os vizinhos diretos e o custo do link.
                          Ex: {'127.0.0.1:5001': 5, '127.0.0.1:5002': 10}
        :param my_network: A rede que este roteador administra diretamente.
                           Ex: '10.0.1.0/24'
        :param update_interval: O intervalo em segundos para enviar atualizações.
        """
        self.my_address = my_address
        self.neighbors = neighbors
        self.my_network = my_network
        self.update_interval = update_interval

        # tabela de roteamento: chave = '10.0.1.0/24' -> {'cost': n, 'next_hop': 'addr_or_network'}
        self.routing_table = {}

        # Passo 1: inicializar tabela
        # 1) rota para a própria rede (custo 0)
        self.routing_table[self.my_network] = {'cost': 0, 'next_hop': self.my_network}

        # 2) rotas para vizinhos diretos
        for neigh_addr, cost in self.neighbors.items():
            # Não anunciar a rede do vizinho aqui — cada roteador anuncia sua própria rede.
            # Mas colocamos uma entrada indicando que existe um salto direto para o vizinho
            # (isso ajuda para testes / debugging)
            # Para consistência com o enunciado, o next_hop é o endereço do vizinho
            self.routing_table[f"via_{neigh_addr}"] = {'cost': cost, 'next_hop': neigh_addr}

        print("Tabela de roteamento inicial:")
        print(json.dumps(self.routing_table, indent=4))

        # Inicia o processo de atualização periódica em uma thread separada
        self._start_periodic_updates()

    def _start_periodic_updates(self):
        """Inicia uma thread para enviar atualizações periodicamente."""
        thread = threading.Thread(target=self._periodic_update_loop)
        thread.daemon = True
        thread.start()

    def _periodic_update_loop(self):
        """Loop que envia atualizações de roteamento em intervalos regulares."""
        while True:
            time.sleep(self.update_interval)
            print(f"[{time.ctime()}] Enviando atualizações periódicas para os vizinhos...")
            try:
                self.send_updates_to_neighbors()
            except Exception as e:
                print(f"Erro durante a atualização periódica: {e}")

    def summarize_routing_table(self, table):
        """
        Implementação básica de sumarização:
        - Agrupa rotas por next_hop.
        - Para cada grupo, tenta combinar pares de redes com mesmo prefix para formar prefix-1,
          repetindo até que não haja mais combinações possíveis.
        - O custo da rota agregada será o máximo entre as rotas originais.
        Observação: esta sumarização é conservadora (não tenta gerar super-redes muito amplas).
        """
        # Primeiro transformamos tabela em estrutura intermediária:
        # next_hop -> { prefix -> list of (network_int, cost) }
        groups = {}
        for net, info in table.items():
            # ignoramos entradas de debug 'via_X' (que não representam redes reais)
            if net.startswith("via_"):
                continue
            try:
                net_int, prefix = parse_network(net)
            except Exception:
                continue
            nh = info['next_hop']
            groups.setdefault(nh, {}).setdefault(prefix, []).append((net_int, info['cost']))

        summarized = {}

        for nh, by_prefix in groups.items():
            # para cada prefix size, tentaremos reduzir
            # copia local para iterar e modificar
            current = {}
            for pref, entries in by_prefix.items():
                # sort by network integer for deterministic merges
                current[pref] = sorted(entries, key=lambda x: x[0])

            # tentar mesclar iterativamente
            changed = True
            while changed:
                changed = False
                new_current = {}
                for pref, entries in current.items():
                    if pref <= MAX_PREFIX or len(entries) < 2:
                        # nada a mesclar aqui
                        new_current.setdefault(pref, []).extend(entries)
                        continue

                    used = [False] * len(entries)
                    merged_entries = []
                    i = 0
                    while i < len(entries):
                        if used[i]:
                            i += 1
                            continue
                        a_int, a_cost = entries[i]
                        merged = False
                        j = i + 1
                        while j < len(entries):
                            if used[j]:
                                j += 1
                                continue
                            b_int, b_cost = entries[j]
                            if can_merge(a_int, pref, b_int, pref):
                                # calcular a base da nova rede (prefix -1)
                                new_pref = pref - 1
                                new_net_int = network_base(a_int, new_pref)
                                new_cost = max(a_cost, b_cost)
                                merged_entries.append((new_net_int, new_cost, new_pref))
                                used[i] = True
                                used[j] = True
                                merged = True
                                changed = True
                                break
                            j += 1
                        if not merged:
                            # não encontrou par para mesclar, mantém
                            merged_entries.append((a_int, a_cost, pref))
                            used[i] = True
                        i += 1

                    # agora normalizamos merged_entries para next round
                    for net_int_val, cost_val, pref_val in merged_entries:
                        new_current.setdefault(pref_val, []).append((net_int_val, cost_val))
                # reorganizar new_current: prefix keys might have duplicates; ensure lists sorted
                current = {p: sorted(lst, key=lambda x: x[0]) for p, lst in new_current.items()}

            # depois de estabilizar, adicionar ao summarized com next_hop = nh
            for pref, entries in current.items():
                for net_int_val, cost_val in entries:
                    net_str = network_str(network_base(net_int_val, pref), pref)
                    summarized[net_str] = {'cost': cost_val, 'next_hop': nh}

        # Mantemos também as entradas 'via_' (vizinho direto) sem alteração para debug
        for net, info in table.items():
            if net.startswith("via_"):
                summarized[net] = info

        return summarized

    def send_updates_to_neighbors(self):
        """
        Envia a tabela de roteamento (potencialmente sumarizada) para todos os vizinhos.
        """
        # Criar uma cópia para sumarizar
        tabela_copia = {k: dict(v) for k, v in self.routing_table.items()}

        # Aplica sumarização
        tabela_sumarizada = self.summarize_routing_table(tabela_copia)

        payload = {
            "sender_address": self.my_address,
            "routing_table": tabela_sumarizada
        }

        for neighbor_address in self.neighbors:
            url = f'http://{neighbor_address}/receive_update'
            try:
                print(f"Enviando tabela para {neighbor_address}")
                requests.post(url, json=payload, timeout=5)
            except requests.exceptions.RequestException as e:
                print(f"Não foi possível conectar ao vizinho {neighbor_address}. Erro: {e}")

    def process_received_update(self, sender_address, sender_table):
        """
        Lógica de Bellman-Ford: atualiza self.routing_table com base na tabela recebida.
        Retorna True se a tabela mudou.
        """
        if sender_address not in self.neighbors:
            print(f"Atenção: atualização recebida de {sender_address}, que não é vizinho conhecido. Ignorando.")
            return False

        link_cost = self.neighbors[sender_address]

        changed = False

        for network, info in sender_table.items():
            # Ignora entradas inválidas / de debug
            if network.startswith("via_"):
                continue

            # valida estrutura
            if not isinstance(info, dict) or 'cost' not in info:
                continue

            try:
                advertised_cost = int(info['cost'])
            except Exception:
                continue

            # nao aceite rotas para minha própria rede vindo de outro roteador
            if network == self.my_network:
                continue

            novo_custo = link_cost + advertised_cost
            atual = self.routing_table.get(network)

            if atual is None:
                # conhecendo uma nova rede
                self.routing_table[network] = {'cost': novo_custo, 'next_hop': sender_address}
                changed = True
                print(f"Nova rota aprendida: {network} via {sender_address} coste {novo_custo}")
            else:
                atual_cost = atual['cost']
                atual_next = atual['next_hop']
                # sempre atualize se o next_hop atual for o remetente (propaga alterações mesmo se aumentar)
                if atual_next == sender_address:
                    if atual_cost != novo_custo:
                        self.routing_table[network] = {'cost': novo_custo, 'next_hop': sender_address}
                        changed = True
                        print(f"Rota atualizada (mesmo next_hop): {network} via {sender_address} cost {novo_custo}")
                else:
                    # se o novo caminho for melhor, troque
                    if novo_custo < atual_cost:
                        self.routing_table[network] = {'cost': novo_custo, 'next_hop': sender_address}
                        changed = True
                        print(f"Rota melhor encontrada: {network} via {sender_address} cost {novo_custo}")

        return changed


# --- API Endpoints ---
# Instância do Flask e do Roteador (serão inicializadas no main)
app = Flask(__name__)
router_instance = None


@app.route('/routes', methods=['GET'])
def get_routes():
    """Endpoint para visualizar a tabela de roteamento atual."""
    if router_instance:
        return jsonify({
            "message": "Tabela de roteamento atual",
            "vizinhos": router_instance.neighbors,
            "my_network": router_instance.my_network,
            "my_address": router_instance.my_address,
            "update_interval": router_instance.update_interval,
            "routing_table": router_instance.routing_table
        })
    return jsonify({"error": "Roteador não inicializado"}), 500


@app.route('/receive_update', methods=['POST'])
def receive_update():
    """Endpoint que recebe atualizações de roteamento de um vizinho."""
    if not request.json:
        return jsonify({"error": "Invalid request"}), 400

    update_data = request.json
    sender_address = update_data.get("sender_address")
    sender_table = update_data.get("routing_table")

    if not sender_address or not isinstance(sender_table, dict):
        return jsonify({"error": "Missing sender_address or routing_table"}), 400

    print(f"Recebida atualização de {sender_address}:")
    print(json.dumps(sender_table, indent=4))

    # Processa update
    changed = router_instance.process_received_update(sender_address, sender_table)

    if changed:
        print("Tabela de roteamento mudou. Enviando atualizações imediatas para vizinhos.")
        # opcional: propagar imediatamente (pode causar muito tráfego em loops de teste)
        try:
            router_instance.send_updates_to_neighbors()
        except Exception as e:
            print(f"Erro ao enviar atualizações imediatas: {e}")

    return jsonify({"status": "success", "message": "Update received"}), 200


if __name__ == '__main__':
    parser = ArgumentParser(description="Simulador de Roteador com Vetor de Distância")
    parser.add_argument('-p', '--port', type=int, default=5000, help="Porta para executar o roteador.")
    parser.add_argument('-f', '--file', type=str, required=True, help="Arquivo CSV de configuração de vizinhos.")
    parser.add_argument('--network', type=str, required=True, help="Rede administrada por este roteador (ex: 10.0.1.0/24).")
    parser.add_argument('--interval', type=int, default=10, help="Intervalo de atualização periódica em segundos.")
    args = parser.parse_args()

    # Leitura do arquivo de configuração de vizinhos
    neighbors_config = {}
    try:
        with open(args.file, mode='r') as infile:
            reader = csv.DictReader(infile)
            for row in reader:
                # aceita 'vizinho' ou 'neighbor_address' como nomes de coluna
                key = row.get('vizinho') or row.get('neighbor_address') or row.get('neighbor')
                if key is None:
                    raise KeyError("Coluna 'vizinho' não encontrada no CSV")
                neighbors_config[key] = int(row['custo'] if 'custo' in row else row.get('cost'))
    except FileNotFoundError:
        print(f"Erro: Arquivo de configuração '{args.file}' não encontrado.")
        exit(1)
    except (KeyError, ValueError) as e:
        print(f"Erro no formato do arquivo CSV: {e}. Verifique as colunas 'vizinho' e 'custo'.")
        exit(1)

    my_full_address = f"127.0.0.1:{args.port}"
    print("--- Iniciando Roteador ---")
    print(f"Endereço: {my_full_address}")
    print(f"Rede Local: {args.network}")
    print(f"Vizinhos Diretos: {neighbors_config}")
    print(f"Intervalo de Atualização: {args.interval}s")
    print("----")

    router_instance = Router(
        my_address=my_full_address,
        neighbors=neighbors_config,
        my_network=args.network,
        update_interval=args.interval
    )

    # Inicia o servidor Flask
    app.run(host='0.0.0.0', port=args.port, debug=False)
