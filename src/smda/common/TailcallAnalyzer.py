import bisect
import json
import logging
from collections import defaultdict
from operator import itemgetter

from smda.common.ExceptionHandling import reraise_non_operational_exception

LOGGER = logging.getLogger(__name__)


class TailcallAnalyzer:
    def __init__(self):
        self.__jumps = defaultdict(set)
        self.__tmp_jumps = defaultdict(list)
        self.__functions = []

    def initFunction(self):
        self.__tmp_jumps = defaultdict(list)

    def addJump(self, source, destination):
        self.__tmp_jumps[source].append(destination)

    def dropJump(self, source, destination):
        """Forget a jump booked for the function being analysed: one that enters another
        routine's body, which is not a call into a new function."""
        destinations = self.__tmp_jumps.get(source)
        if destinations and destination in destinations:
            destinations.remove(destination)

    def finalizeFunction(self, function_state):
        for source, destinations in self.__tmp_jumps.items():
            self.__jumps[source].update(destinations)
        self.__tmp_jumps.clear()
        self.__functions.append(function_state)

    def discardFunction(self, start_addr):
        self.__functions = [function for function in self.__functions if function.start_addr != start_addr]

    def getTailcalls(self):
        result = []
        # jumps sorted by (destination, source)
        jumps = sorted(
            ((s, d) for s in self.__jumps for d in self.__jumps[s]),
            key=itemgetter(1, 0),
        )
        jumps_dest = [d for s, d in jumps]
        # for each function generate the intervals that contain the instructions
        for function in self.__functions:
            # check if there are any jumps from outside the function to inside the function
            function_intervals = self.__getFunctionIntervals(function)
            if not function_intervals:
                # empty function?
                continue
            min_addr = min(interval[0] for interval in function_intervals)
            max_addr = max(interval[1] for interval in function_intervals)
            for source, destination in jumps[
                bisect.bisect_left(jumps_dest, min_addr) : bisect.bisect_right(jumps_dest, max_addr)
            ]:
                if (
                    # the jumps destination is different from the functions start address
                    destination != function.start_addr
                    and
                    # the jumps destination is in one of the functions intervals
                    any((first <= destination <= last) for first, last in function_intervals)
                    and
                    # the jump originates from outside the function (outside all intervals)
                    all((source < first or source > last) for first, last in function_intervals)
                ):
                    result.append(
                        {
                            "source_addr": source,
                            "destination_addr": destination,
                            "destination_function": function.start_addr,
                        }
                    )

        return result

    def __getFunctionIntervals(self, function_state):
        intervals = []
        instructions = sorted(function_state.instructions, key=itemgetter(0))
        if not instructions:
            return intervals
        first_instruction = instructions[0]
        last_instruction = first_instruction
        for instruction in instructions:
            if instruction[0] > last_instruction[0] + last_instruction[1]:
                intervals.append((first_instruction[0], last_instruction[0]))
                first_instruction = instruction
            last_instruction = instruction
        intervals.append((first_instruction[0], last_instruction[0]))
        return intervals

    def __getFunctionByStartAddr(self, start_addr):
        for function in self.__functions:
            if function.start_addr == start_addr:
                return function

    def __printIntervals(self, intervals):
        # return
        if len(intervals) < 25:
            for one, two in intervals:
                LOGGER.debug("  0x%x -> 0x%x", one, two)
        else:
            LOGGER.debug("Function has too many intervals to display")

    def resolveTailcalls(self, disassembler, verbose=False):
        newly_created_functions = set()
        for tailcall in self.getTailcalls():
            if disassembler._analysisTimeoutTripped():
                break
            if verbose:
                LOGGER.debug("Processing tailcall:\n%s", json.dumps(tailcall, indent=2, sort_keys=True))
            # remove the information from the function-analysis state of the disassembly
            function = self.__getFunctionByStartAddr(tailcall["destination_function"])
            if not function or function.is_tailcall_function:
                disassembler.analyzeFunction(tailcall["destination_function"])
                continue

            self.__functions.remove(function)
            if function:
                if verbose:
                    LOGGER.debug("Old function:")
                    self.__printIntervals(self.__getFunctionIntervals(function))
                function.revertAnalysis()

            # analyze the tailcall destination as function
            disassembler.analyzeFunction(tailcall["destination_addr"])
            newly_created_functions.add(tailcall["destination_addr"])
            function = self.__getFunctionByStartAddr(tailcall["destination_addr"])
            absorbed = function is not None and tailcall["destination_function"] in function.instruction_start_bytes
            candidate = disassembler.fc_manager.candidates.get(tailcall["destination_function"])
            declared_entry = candidate is not None and candidate.isLandingPadEntry()
            if function and (not absorbed or declared_entry):
                # analyze the (previously) broken function a second time
                try:
                    disassembler.analyzeFunction(tailcall["destination_function"])
                    function = self.__getFunctionByStartAddr(tailcall["destination_function"])
                    function.is_tailcall_function = True
                except Exception as exc:
                    reraise_non_operational_exception(exc)
                    # print ("0x{:x} -> 0x{:x}".format(tailcall["destination_function"], tailcall["destination_addr"]))
            elif verbose:
                LOGGER.debug(
                    "**** 0x{:x} IS NOW PART OF 0x{:x}".format(
                        tailcall["destination_function"], tailcall["destination_addr"]
                    )
                )

            if verbose:
                function = self.__getFunctionByStartAddr(tailcall["destination_function"])
                new_function = self.__getFunctionByStartAddr(tailcall["destination_addr"])
                LOGGER.debug("New function:")
                if new_function:
                    self.__printIntervals(self.__getFunctionIntervals(new_function))
                LOGGER.debug("Re-disassembled old function:")
                if function:
                    self.__printIntervals(self.__getFunctionIntervals(function))
        return sorted(newly_created_functions)
